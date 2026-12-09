use chrono::{Local, Timelike, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BeaconFixLocation {
    pub valid: bool,
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f64,
    pub elevation_m: Option<f64>,
    pub place: String,
    pub city: String,
    pub region: String,
    pub country: String,
    pub source: String,
    pub anchor_name: String,
    pub at_home: bool,
    pub away_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeatherSnapshot {
    pub ok: bool,
    pub location: String,
    pub temp_f: f64,
    pub feels_like_f: f64,
    pub humidity: u32,
    pub cloud_cover: u32,
    pub precip_mm: f64,
    pub wind_mph: f64,
    pub weather_code: i32,
    pub condition: String,
    pub condition_label: String,
    pub is_day: bool,
    pub fetched_at: String,
    pub source: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub lat: f64,
    #[serde(default)]
    pub lon: f64,
    #[serde(default)]
    pub accuracy_m: f64,
    #[serde(default)]
    pub elevation_m: Option<f64>,
    #[serde(default)]
    pub anchor_name: String,
    #[serde(default)]
    pub at_home: bool,
    #[serde(default)]
    pub away_text: String,
    #[serde(default)]
    pub beaconfix_active: bool,
    #[serde(default)]
    pub fix_source: String,
    #[serde(default)]
    pub pressure: String,
    #[serde(default)]
    pub aqi: Option<u32>,
    #[serde(default)]
    pub aqi_label: String,
    #[serde(default)]
    pub radio_station: String,
    #[serde(default)]
    pub rain_summary: String,
}

#[derive(Debug, Deserialize)]
struct OpenMeteoCurrent {
    #[serde(default)]
    temperature_2m: f64,
    #[serde(default)]
    relative_humidity_2m: f64,
    #[serde(default)]
    apparent_temperature: f64,
    #[serde(default)]
    is_day: i32,
    #[serde(default)]
    precipitation: f64,
    #[serde(default)]
    weather_code: i32,
    #[serde(default)]
    cloud_cover: f64,
    #[serde(default)]
    wind_speed_10m: f64,
}

#[derive(Debug, Deserialize)]
struct OpenMeteoResp {
    current: Option<OpenMeteoCurrent>,
}

pub fn map_wmo_code(code: i32) -> (&'static str, &'static str) {
    match code {
        0 => ("clear", "Clear"),
        1 | 2 => ("partly_cloudy", "Partly Cloudy"),
        3 => ("overcast", "Overcast"),
        45 | 48 => ("fog", "Fog"),
        51 | 53 | 55 | 56 | 57 => ("drizzle", "Drizzle"),
        61 | 63 | 65 | 66 | 67 | 80 | 81 | 82 => ("rain", "Rain"),
        71 | 73 | 75 | 77 | 85 | 86 => ("snow", "Snow"),
        95 | 96 | 99 => ("storm", "Thunderstorm"),
        _ => ("partly_cloudy", "Variable"),
    }
}

fn map_condition_text(text: &str) -> &'static str {
    let low = text.to_ascii_lowercase();
    if low.contains("thunder") || low.contains("storm") {
        "storm"
    } else if low.contains("snow") || low.contains("flurr") {
        "snow"
    } else if low.contains("rain") || low.contains("shower") {
        "rain"
    } else if low.contains("drizzle") {
        "drizzle"
    } else if low.contains("fog") || low.contains("mist") {
        "fog"
    } else if low.contains("overcast") {
        "overcast"
    } else if low.contains("cloud") {
        "partly_cloudy"
    } else {
        "clear"
    }
}

pub fn beaconfix_data_dir() -> Option<PathBuf> {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local).join("BeaconFix");
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

/// Reads exact BeaconFix location (`state.json` sub-meter fix + `live-state.json` + `widget.json`)
/// and live BeaconFix weather (Open-Meteo + NOAA Weather Radio) from a BeaconFix data folder.
pub fn read_beaconfix_snapshot(dir: &Path) -> (Option<BeaconFixLocation>, Option<WeatherSnapshot>) {
    let mut loc: Option<BeaconFixLocation> = None;

    // 1. Read live-state.json (fast, ~1KB)
    if let Ok(raw) = std::fs::read_to_string(dir.join("live-state.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if v.get("valid").and_then(|x| x.as_bool()).unwrap_or(false) {
                let lat = v.get("lat").and_then(|x| x.as_f64()).unwrap_or(0.0);
                let lon = v.get("lon").and_then(|x| x.as_f64()).unwrap_or(0.0);
                if lat != 0.0 || lon != 0.0 {
                    loc = Some(BeaconFixLocation {
                        valid: true,
                        lat,
                        lon,
                        accuracy_m: v.get("accuracy").and_then(|x| x.as_f64()).unwrap_or(150.0),
                        elevation_m: v.get("elev").and_then(|x| x.as_f64()),
                        place: v.get("place").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        city: v.get("city").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        region: v.get("region").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        country: v.get("country").and_then(|x| x.as_str()).unwrap_or("United States").to_string(),
                        source: v.get("source").and_then(|x| x.as_str()).unwrap_or("beaconfix-live").to_string(),
                        anchor_name: String::new(),
                        at_home: v.pointer("/stats/atHome").and_then(|x| x.as_bool()).unwrap_or(false),
                        away_text: v.pointer("/stats/awayText").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    });
                }
            }
        }
    }

    // 2. Refine with sub-meter fix + elevation + anchor from state.json when tighter accuracy exists
    if let Ok(raw) = std::fs::read_to_string(dir.join("state.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            let st_lat = v.get("lat").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let st_lon = v.get("lon").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let st_acc = v.get("accuracy").and_then(|x| x.as_f64()).unwrap_or(9999.0);
            let st_elev = v.get("elevation").or_else(|| v.get("elev")).and_then(|x| x.as_f64());
            let mut anchor_name = String::new();
            if let Some(anchors) = v.get("anchors").and_then(|x| x.as_array()) {
                if let Some(a) = anchors.iter().find(|a| {
                    a.get("ref").and_then(|x| x.as_bool()).unwrap_or(false)
                        || a.get("kind").and_then(|x| x.as_str()) == Some("this-computer")
                }) {
                    anchor_name = a.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
                }
            }
            if v.get("valid").and_then(|x| x.as_bool()).unwrap_or(false) && (st_lat != 0.0 || st_lon != 0.0) {
                let prev_acc = loc.as_ref().map(|l| l.accuracy_m).unwrap_or(99999.0);
                if st_acc <= prev_acc {
                    let prev_at_home = loc.as_ref().map(|l| l.at_home).unwrap_or(false);
                    let prev_away = loc.as_ref().map(|l| l.away_text.clone()).unwrap_or_default();
                    loc = Some(BeaconFixLocation {
                        valid: true,
                        lat: st_lat,
                        lon: st_lon,
                        accuracy_m: st_acc,
                        elevation_m: st_elev.or_else(|| loc.as_ref().and_then(|l| l.elevation_m)),
                        place: v.get("place").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        city: v.get("city").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        region: v.get("region").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        country: v.get("country").and_then(|x| x.as_str()).unwrap_or("United States").to_string(),
                        source: v.get("source").and_then(|x| x.as_str()).unwrap_or("beaconfix-anchor").to_string(),
                        anchor_name,
                        at_home: v.pointer("/stats/atHome").and_then(|x| x.as_bool()).unwrap_or(prev_at_home),
                        away_text: v.pointer("/stats/awayText").and_then(|x| x.as_str()).unwrap_or(&prev_away).to_string(),
                    });
                } else if let Some(ref mut l) = loc {
                    if l.elevation_m.is_none() {
                        l.elevation_m = st_elev;
                    }
                    if l.anchor_name.is_empty() {
                        l.anchor_name = anchor_name;
                    }
                }
            }
        }
    }

    // 3. Read widget.json (location fallback + rich live Open-Meteo + NOAA Weather Radio)
    let mut weather_snap: Option<WeatherSnapshot> = None;
    if let Ok(raw) = std::fs::read_to_string(dir.join("widget.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if loc.is_none() {
                if let Some(wloc) = v.get("location") {
                    let lat = wloc.get("lat").and_then(|x| x.as_f64()).unwrap_or(0.0);
                    let lon = wloc.get("lon").and_then(|x| x.as_f64()).unwrap_or(0.0);
                    if lat != 0.0 || lon != 0.0 {
                        loc = Some(BeaconFixLocation {
                            valid: true,
                            lat,
                            lon,
                            accuracy_m: wloc.get("accuracy").and_then(|x| x.as_f64()).unwrap_or(150.0),
                            elevation_m: None,
                            place: wloc.get("place").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                            city: wloc.get("city").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                            region: wloc.get("region").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                            country: "United States".into(),
                            source: wloc.get("source").and_then(|x| x.as_str()).unwrap_or("beaconfix-widget").to_string(),
                            anchor_name: String::new(),
                            at_home: v.pointer("/fix/atHome").and_then(|x| x.as_bool()).unwrap_or(false),
                            away_text: v.pointer("/fix/awayText").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        });
                    }
                }
            }

            let cur = v.pointer("/weather/current");
            if let Some(c) = cur {
                if let Some(temp_f) = c.get("tempValue").and_then(|x| x.as_f64()) {
                    let feels_f = c.get("feelsValue").and_then(|x| x.as_f64()).unwrap_or(temp_f);
                    let cond_lbl = c.get("condition").and_then(|x| x.as_str()).unwrap_or("Clear").to_string();
                    let cond = map_condition_text(&cond_lbl).to_string();
                    let wind_mph = c.get("windSpeedMph").and_then(|x| x.as_f64()).unwrap_or(0.0);
                    let humidity = c.get("humidity").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                    let cloud = c.get("cloud").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                    let pressure = c.get("pressure").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let aqi = c.get("aqi").and_then(|x| x.as_u64()).map(|n| n as u32);
                    let aqi_label = c.get("aqiLabel").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let is_day = v.pointer("/weather/isDay").and_then(|x| x.as_bool()).unwrap_or_else(|| {
                        let hr = Local::now().hour();
                        (7..18).contains(&hr)
                    });
                    let radio_station = v.pointer("/weather/radio/station").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let rain_summary = v.pointer("/weather/rain/text").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let l = loc.clone().unwrap_or_default();
                    let loc_label = if !l.place.is_empty() {
                        l.place.clone()
                    } else if !l.city.is_empty() {
                        format!("{}, {}", l.city, l.region)
                    } else {
                        "BeaconFix Location".into()
                    };
                    weather_snap = Some(WeatherSnapshot {
                        ok: true,
                        location: loc_label,
                        temp_f: (temp_f * 10.0).round() / 10.0,
                        feels_like_f: (feels_f * 10.0).round() / 10.0,
                        humidity,
                        cloud_cover: cloud,
                        precip_mm: 0.0,
                        wind_mph: (wind_mph * 10.0).round() / 10.0,
                        weather_code: 1,
                        condition: cond,
                        condition_label: cond_lbl,
                        is_day,
                        fetched_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                        source: "beaconfix".into(),
                        city: l.city,
                        region: l.region,
                        country: l.country,
                        lat: l.lat,
                        lon: l.lon,
                        accuracy_m: l.accuracy_m,
                        elevation_m: l.elevation_m,
                        anchor_name: l.anchor_name,
                        at_home: l.at_home,
                        away_text: l.away_text,
                        beaconfix_active: true,
                        fix_source: l.source,
                        pressure,
                        aqi,
                        aqi_label,
                        radio_station,
                        rain_summary,
                    });
                }
            }
        }
    }

    (loc, weather_snap)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AutoGeoFix {
    pub location: String,
    pub city: String,
    pub region: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
    pub source: String,
}

fn format_place_label(city: &str, region: &str, country: &str) -> String {
    let c = city.trim();
    let r = region.trim();
    let co = country.trim();
    if !c.is_empty() && !r.is_empty() {
        format!("{c}, {r}")
    } else if !c.is_empty() && !co.is_empty() {
        format!("{c}, {co}")
    } else if !c.is_empty() {
        c.to_string()
    } else if !r.is_empty() {
        r.to_string()
    } else {
        co.to_string()
    }
}

/// Parses IP geolocation responses from either `ipwho.is` or `ip-api.com`.
pub fn parse_auto_geo_json(raw: &str) -> Option<AutoGeoFix> {
    let v: Value = serde_json::from_str(raw.trim()).ok()?;
    let ipwho_ok = v.get("success").and_then(|x| x.as_bool()) == Some(true);
    let ipapi_ok = v
        .get("status")
        .and_then(|x| x.as_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("success"));
    if !ipwho_ok && !ipapi_ok {
        return None;
    }
    let lat = v
        .get("latitude")
        .or_else(|| v.get("lat"))
        .and_then(|x| x.as_f64())?;
    let lon = v
        .get("longitude")
        .or_else(|| v.get("lon"))
        .and_then(|x| x.as_f64())?;
    if !lat.is_finite() || !lon.is_finite() || (lat == 0.0 && lon == 0.0) {
        return None;
    }
    let city = v.get("city").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let region = v
        .get("region")
        .or_else(|| v.get("regionName"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let country = v
        .get("country")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let location = format_place_label(&city, &region, &country);
    if location.is_empty() {
        return None;
    }
    Some(AutoGeoFix {
        location,
        city,
        region,
        country,
        lat,
        lon,
        source: if ipwho_ok { "auto-geo:ipwho" } else { "auto-geo:ip-api" }.into(),
    })
}

fn encode_query_param(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.trim().bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else if b == b' ' {
            out.push_str("%20");
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Automatically detects approximate city/region/coordinates via public IP geolocation.
pub async fn detect_auto_geo() -> Option<AutoGeoFix> {
    let client = Client::builder()
        .user_agent("StalwartCorset/2.5")
        .timeout(Duration::from_secs(4))
        .build()
        .ok()?;
    for url in [
        "https://ipwho.is/",
        "http://ip-api.com/json/?fields=status,city,regionName,country,lat,lon",
    ] {
        if let Ok(resp) = client.get(url).send().await {
            if resp.status().is_success() {
                if let Ok(body) = resp.text().await {
                    if let Some(fix) = parse_auto_geo_json(&body) {
                        return Some(fix);
                    }
                }
            }
        }
    }
    None
}

/// Resolves an optional user-entered city/region name via Open-Meteo Geocoding API.
pub async fn geocode_place_name(place: &str) -> Option<AutoGeoFix> {
    let clean = place.trim();
    if clean.is_empty() || clean.eq_ignore_ascii_case("Local Workstation") {
        return None;
    }
    let client = Client::builder()
        .user_agent("StalwartCorset/2.5")
        .timeout(Duration::from_secs(4))
        .build()
        .ok()?;
    let url = format!(
        "https://geocoding-api.open-meteo.com/v1/search?name={}&count=1&language=en&format=json",
        encode_query_param(clean)
    );
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    let first = v.get("results")?.as_array()?.first()?;
    let lat = first.get("latitude")?.as_f64()?;
    let lon = first.get("longitude")?.as_f64()?;
    let city = first.get("name").and_then(|x| x.as_str()).unwrap_or(clean).to_string();
    let region = first.get("admin1").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let country = first.get("country").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let location = format_place_label(&city, &region, &country);
    Some(AutoGeoFix {
        location: if location.is_empty() { clean.to_string() } else { location },
        city,
        region,
        country,
        lat,
        lon,
        source: "open-meteo-geocode".into(),
    })
}

pub fn offline_fallback_weather() -> WeatherSnapshot {
    let hour = Local::now().hour();
    let is_day = (7..18).contains(&hour);
    WeatherSnapshot {
        ok: true,
        location: "Local Workstation".into(),
        temp_f: if is_day { 48.0 } else { 38.0 },
        feels_like_f: if is_day { 45.0 } else { 34.0 },
        humidity: 62,
        cloud_cover: if is_day { 25 } else { 35 },
        precip_mm: 0.0,
        wind_mph: 5.0,
        weather_code: if is_day { 1 } else { 0 },
        condition: if is_day { "partly_cloudy" } else { "clear" }.into(),
        condition_label: if is_day { "Circadian Mild" } else { "Clear Night" }.into(),
        is_day,
        fetched_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        source: "offline-fallback".into(),
        city: String::new(),
        region: String::new(),
        country: String::new(),
        lat: 0.0,
        lon: 0.0,
        accuracy_m: 0.0,
        elevation_m: None,
        anchor_name: String::new(),
        at_home: false,
        away_text: String::new(),
        beaconfix_active: false,
        fix_source: String::new(),
        pressure: String::new(),
        aqi: None,
        aqi_label: String::new(),
        radio_station: String::new(),
        rain_summary: String::new(),
    }
}

pub struct WeatherService {
    cache: Mutex<Option<(Instant, WeatherSnapshot)>>,
}

impl Default for WeatherService {
    fn default() -> Self {
        Self::new()
    }
}

impl WeatherService {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(None),
        }
    }

    pub fn current_beaconfix(&self) -> (Option<BeaconFixLocation>, Option<WeatherSnapshot>) {
        if let Some(dir) = beaconfix_data_dir() {
            return read_beaconfix_snapshot(&dir);
        }
        (None, None)
    }

    pub async fn get_weather(&self) -> WeatherSnapshot {
        self.get_weather_with_client(None).await
    }

    /// Reads local BeaconFix weather first, otherwise uses automatic IP geolocation + Open-Meteo
    /// (falling back to offline workstation state only when offline).
    pub async fn get_weather_with_client(&self, client: Option<&Client>) -> WeatherSnapshot {
        // 1. Always prefer live BeaconFix exact fix + live weather (Open-Meteo + NOAA NWR)
        let (bf_loc, bf_weather) = self.current_beaconfix();
        if let Some(snap) = bf_weather {
            return snap;
        }

        // 2. Otherwise check 15-min remote cache
        if let Ok(guard) = self.cache.lock() {
            if let Some((fetched_at, snap)) = guard.as_ref() {
                if fetched_at.elapsed() < CACHE_TTL {
                    let mut out = snap.clone();
                    if let Some(ref l) = bf_loc {
                        out.lat = l.lat;
                        out.lon = l.lon;
                        out.accuracy_m = l.accuracy_m;
                        out.elevation_m = l.elevation_m;
                        out.beaconfix_active = true;
                        out.location = l.place.clone();
                    }
                    return out;
                }
            }
        }

        let resolved_loc = match bf_loc {
            Some(l) => Some(l),
            None => detect_auto_geo().await.map(|g| BeaconFixLocation {
                valid: true,
                lat: g.lat,
                lon: g.lon,
                accuracy_m: 3500.0,
                elevation_m: None,
                place: g.location,
                city: g.city,
                region: g.region,
                country: g.country,
                source: g.source,
                anchor_name: String::new(),
                at_home: false,
                away_text: String::new(),
            }),
        };

        let owned_client = if client.is_none() {
            Client::builder()
                .user_agent("StalwartCorset/2.5")
                .timeout(Duration::from_secs(4))
                .build()
                .ok()
        } else {
            None
        };
        let http_cli = client.or(owned_client.as_ref());

        let snap = match (http_cli, resolved_loc.as_ref()) {
            (Some(c), Some(loc)) => match self.fetch_live_with_client(c, loc.lat, loc.lon, Some(loc)).await {
                Some(live) => live,
                None => Self::offline_with_beaconfix(resolved_loc),
            },
            _ => Self::offline_with_beaconfix(resolved_loc),
        };

        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some((Instant::now(), snap.clone()));
        }
        snap
    }

    fn offline_with_beaconfix(bf_loc: Option<BeaconFixLocation>) -> WeatherSnapshot {
        let mut fb = offline_fallback_weather();
        if let Some(l) = bf_loc {
            let is_bf = !l.source.starts_with("auto-geo");
            fb.location = if !l.place.is_empty() { l.place } else { fb.location };
            fb.city = l.city;
            fb.region = l.region;
            fb.country = l.country;
            fb.lat = l.lat;
            fb.lon = l.lon;
            fb.accuracy_m = l.accuracy_m;
            fb.elevation_m = l.elevation_m;
            fb.anchor_name = l.anchor_name;
            fb.at_home = l.at_home;
            fb.away_text = l.away_text;
            fb.beaconfix_active = is_bf;
            fb.fix_source = l.source;
        }
        fb
    }

    async fn fetch_live_with_client(
        &self,
        client: &Client,
        lat: f64,
        lon: f64,
        bf_loc: Option<&BeaconFixLocation>,
    ) -> Option<WeatherSnapshot> {
        let url = format!(
            "https://api.open-meteo.com/v1/forecast?latitude={lat:.5}&longitude={lon:.5}&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,precipitation,weather_code,cloud_cover,wind_speed_10m&temperature_unit=fahrenheit&wind_speed_unit=mph"
        );
        let resp = client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: OpenMeteoResp = resp.json().await.ok()?;
        let cur = body.current?;
        let (cond, label) = map_wmo_code(cur.weather_code);
        Some(WeatherSnapshot {
            ok: true,
            location: bf_loc
                .map(|l| l.place.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{lat:.4}, {lon:.4}")),
            temp_f: (cur.temperature_2m * 10.0).round() / 10.0,
            feels_like_f: (cur.apparent_temperature * 10.0).round() / 10.0,
            humidity: cur.relative_humidity_2m.round().clamp(0.0, 100.0) as u32,
            cloud_cover: cur.cloud_cover.round().clamp(0.0, 100.0) as u32,
            precip_mm: (cur.precipitation * 100.0).round() / 100.0,
            wind_mph: (cur.wind_speed_10m * 10.0).round() / 10.0,
            weather_code: cur.weather_code,
            condition: cond.into(),
            condition_label: label.into(),
            is_day: cur.is_day != 0,
            fetched_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            source: "open-meteo".into(),
            city: bf_loc.map(|l| l.city.clone()).unwrap_or_default(),
            region: bf_loc.map(|l| l.region.clone()).unwrap_or_default(),
            country: bf_loc.map(|l| l.country.clone()).unwrap_or_default(),
            lat,
            lon,
            accuracy_m: bf_loc.map(|l| l.accuracy_m).unwrap_or(0.0),
            elevation_m: bf_loc.and_then(|l| l.elevation_m),
            anchor_name: bf_loc.map(|l| l.anchor_name.clone()).unwrap_or_default(),
            at_home: bf_loc.map(|l| l.at_home).unwrap_or(false),
            away_text: bf_loc.map(|l| l.away_text.clone()).unwrap_or_default(),
            beaconfix_active: bf_loc.is_some_and(|l| !l.source.starts_with("auto-geo")),
            fix_source: bf_loc.map(|l| l.source.clone()).unwrap_or_default(),
            pressure: String::new(),
            aqi: None,
            aqi_label: String::new(),
            radio_station: String::new(),
            rain_summary: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wmo_mapping_and_fallback() {
        assert_eq!(map_wmo_code(0), ("clear", "Clear"));
        assert_eq!(map_wmo_code(2), ("partly_cloudy", "Partly Cloudy"));
        assert_eq!(map_wmo_code(3), ("overcast", "Overcast"));
        assert_eq!(map_wmo_code(45), ("fog", "Fog"));
        assert_eq!(map_wmo_code(53), ("drizzle", "Drizzle"));
        assert_eq!(map_wmo_code(63), ("rain", "Rain"));
        assert_eq!(map_wmo_code(73), ("snow", "Snow"));
        assert_eq!(map_wmo_code(95), ("storm", "Thunderstorm"));

        let fb = offline_fallback_weather();
        assert!(fb.ok);
        assert_eq!(fb.source, "offline-fallback");
        assert!(!fb.condition.is_empty());
    }

    #[test]
    fn test_read_beaconfix_snapshot_fixture() {
        let dir = std::env::temp_dir().join("stalwart_bf_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("live-state.json"),
            r#"{"valid":true,"lat":37.7749,"lon":-122.4194,"accuracy":150,"place":"Sample City, Example State","city":"Sample City","region":"Example State","stats":{"atHome":true,"awayText":"AT HOME"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("state.json"),
            r#"{"valid":true,"lat":37.77490123,"lon":-122.41940456,"accuracy":1,"elevation":42,"place":"Sample City, Example State","city":"Sample City","region":"Example State","source":"anchor","anchors":[{"name":"Test Anchor","kind":"this-computer","ref":true}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("widget.json"),
            r#"{"weather":{"isDay":false,"current":{"tempValue":40.1,"feelsValue":32.7,"condition":"Mostly clear","windSpeedMph":7.1,"humidity":62,"cloud":37,"pressure":"29.92 inHg","aqi":30,"aqiLabel":"Good"},"radio":{"station":"WX00"},"rain":{"text":"No rain in the next 2 h"}}}"#,
        )
        .unwrap();

        let (loc, wx) = read_beaconfix_snapshot(&dir);
        let l = loc.unwrap();
        assert_eq!(l.accuracy_m, 1.0);
        assert!((l.lat - 37.77490123).abs() < 1e-6);
        assert_eq!(l.anchor_name, "Test Anchor");
        let w = wx.unwrap();
        assert_eq!(w.source, "beaconfix");
        assert_eq!(w.temp_f, 40.1);
        assert_eq!(w.radio_station, "WX00");
        assert!(w.beaconfix_active);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_auto_geo_json_supports_ipwho_and_ipapi() {
        let ipwho = r#"{"success":true,"city":"Pittsburgh","region":"Pennsylvania","country":"United States","latitude":40.4406,"longitude":-79.9959}"#;
        let g1 = parse_auto_geo_json(ipwho).expect("ipwho parsed");
        assert_eq!(g1.location, "Pittsburgh, Pennsylvania");
        assert_eq!(g1.city, "Pittsburgh");
        assert_eq!(g1.region, "Pennsylvania");
        assert!((g1.lat - 40.4406).abs() < 1e-4);

        let ipapi = r#"{"status":"success","city":"Austin","regionName":"Texas","country":"United States","lat":30.2672,"lon":-97.7431}"#;
        let g2 = parse_auto_geo_json(ipapi).expect("ipapi parsed");
        assert_eq!(g2.location, "Austin, Texas");
        assert_eq!(g2.source, "auto-geo:ip-api");

        let failed = r#"{"success":false}"#;
        assert!(parse_auto_geo_json(failed).is_none());
    }
}
