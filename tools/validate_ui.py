import re
import sys
from pathlib import Path

repo_root = Path(__file__).resolve().parent.parent
ui_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (repo_root / "corset-ui")
js_text = (ui_dir / "app.js").read_text(encoding="utf-8")
css_text = (ui_dir / "styles.css").read_text(encoding="utf-8")
html_text = (ui_dir / "index.html").read_text(encoding="utf-8")

print(f"index.html: {len(html_text.splitlines())} lines, {len(html_text)} chars")
print(f"styles.css: {len(css_text.splitlines())} lines, {len(css_text)} chars")
print(f"app.js:     {len(js_text.splitlines())} lines, {len(js_text)} chars")

# 1. CSS brace balance ignoring comments and strings
def check_css(s):
    i, n = 0, len(s)
    depth = 0
    line = 1
    while i < n:
        ch = s[i]
        if ch == '\n':
            line += 1
            i += 1
        elif ch == '/' and i + 1 < n and s[i + 1] == '*':
            end = s.find('*/', i + 2)
            if end == -1:
                return f"Unclosed CSS comment starting line {line}"
            line += s[i:end + 2].count('\n')
            i = end + 2
        elif ch in ("'", '"'):
            q = ch
            i += 1
            while i < n and s[i] != q:
                if s[i] == '\\':
                    i += 2
                    continue
                if s[i] == '\n':
                    line += 1
                i += 1
            i += 1
        elif ch == '{':
            depth += 1
            i += 1
        elif ch == '}':
            depth -= 1
            if depth < 0:
                return f"Unexpected '}}' in CSS at line {line}"
            i += 1
        else:
            i += 1
    return None if depth == 0 else f"Unclosed '{{' in CSS (depth={depth})"

css_err = check_css(css_text)
print("CSS check:", css_err or "OK (depth=0)")
if css_err:
    sys.exit(1)

# 2. Check top-level duplicate function / const / let declarations in app.js
top_funcs = {}
top_vars = {}
dups = []
for idx, ln in enumerate(js_text.splitlines(), 1):
    m_fn = re.match(r"^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(", ln)
    if m_fn:
        name = m_fn.group(1)
        if name in top_funcs:
            dups.append(f"Duplicate top-level function '{name}' at lines {top_funcs[name]} and {idx}")
        top_funcs[name] = idx
    m_var = re.match(r"^(?:const|let)\s+([A-Za-z_$][\w$]*)\b", ln)
    if m_var:
        name = m_var.group(1)
        if name in top_vars or name in top_funcs:
            prev = top_vars.get(name) or top_funcs.get(name)
            dups.append(f"Duplicate top-level binding '{name}' at lines {prev} and {idx}")
        top_vars[name] = idx

if dups:
    print("DUPLICATE DECLARATIONS FOUND:")
    for d in dups:
        print("  !", d)
    sys.exit(1)
else:
    print(f"Top-level declarations check: OK ({len(top_funcs)} functions, {len(top_vars)} const/let bindings, 0 duplicates)")

# 3. Verify key required symbols exist in app.js, styles.css, index.html
required_js = [
    "LiquidBrain",
    "openBrainInspectorModal",
    "WORK_ARCHETYPES",
    "classifyWorkArchetype",
    "hydrateEvoTask",
    "hydrateAllEvoTasks",
    "loadPersistedAssignedTasks",
    "correlateSelfImproveToTasks",
    "ingestTaskExecutionEvent",
    "renderBespokeWorkCard",
    "renderEvoTaskbar",
    "renderOverviewAssignedWorkCard",
    "renderSidebarAssignedWorkSection",
    "renderTaskDossierView",
    "updateTaskDossierInPlace",
    "openTaskDossier",
    "executeAssignedTaskWithBrain",
    "renderRichText",
    "renderMarkdown",
    "renderRichFileViewer",
]
missing = [sym for sym in required_js if sym not in js_text]
if missing:
    print("MISSING JS SYMBOLS:", missing)
    sys.exit(1)
print("Required JS symbols check: OK")

for id_req in ["liquidBrainLayer", "liquidBrainCanvas", "neuralCortexMount"]:
    if id_req not in html_text:
        print("MISSING HTML ID:", id_req)
        sys.exit(1)
print("Required HTML mounts check: OK")


# 4. Full JS delimiter & template-literal scanner (handles comments, strings, template ${...}, regex literals)
def scan_js_balance(src):
    n = len(src)
    i = 0
    line = 1
    stack = []
    prev_sig = ''

    regex_prev_keywords = {
        'return', 'case', 'throw', 'delete', 'void', 'typeof', 'instanceof', 'in', 'of', 'new', 'yield', 'await'
    }

    def can_start_regex():
        if not prev_sig:
            return True
        if prev_sig in regex_prev_keywords:
            return True
        return prev_sig in ('(', '[', '{', ',', ';', ':', '=', '!', '&', '|', '?', '+', '-', '*', '%', '~', '^', '<', '>')

    while i < n:
        ch = src[i]
        if ch == '\n':
            line += 1
            i += 1
            continue
        if ch in ' \t\r':
            i += 1
            continue
        if ch == '/' and i + 1 < n and src[i + 1] == '/':
            end = src.find('\n', i + 2)
            if end == -1:
                break
            i = end
            continue
        if ch == '/' and i + 1 < n and src[i + 1] == '*':
            end = src.find('*/', i + 2)
            if end == -1:
                return f"Unclosed block comment at line {line}"
            line += src[i:end + 2].count('\n')
            i = end + 2
            continue
        if ch in ("'", '"'):
            q = ch
            start_ln = line
            i += 1
            while i < n and src[i] != q:
                if src[i] == '\\':
                    if i + 1 < n and src[i + 1] == '\n':
                        line += 1
                    i += 2
                    continue
                if src[i] == '\n':
                    return f"Unescaped newline in {q} string starting at line {start_ln}"
                i += 1
            if i >= n:
                return f"Unclosed {q} string starting at line {start_ln}"
            i += 1
            prev_sig = 'STR'
            continue
        if ch == '`':
            stack.append(('`', line))
            i += 1
            while i < n:
                if src[i] == '\\':
                    if i + 1 < n and src[i + 1] == '\n':
                        line += 1
                    i += 2
                    continue
                if src[i] == '\n':
                    line += 1
                    i += 1
                    continue
                if src[i] == '`':
                    stack.pop()
                    i += 1
                    prev_sig = 'TPL'
                    break
                if src[i] == '$' and i + 1 < n and src[i + 1] == '{':
                    stack.append(('${', line))
                    i += 2
                    prev_sig = '{'
                    break
                i += 1
            else:
                return f"Unclosed template literal from stack {stack[-3:]}"
            continue
        if ch == '}' and stack and stack[-1][0] == '${':
            stack.pop()
            i += 1
            while i < n:
                if src[i] == '\\':
                    if i + 1 < n and src[i + 1] == '\n':
                        line += 1
                    i += 2
                    continue
                if src[i] == '\n':
                    line += 1
                    i += 1
                    continue
                if src[i] == '`':
                    if not stack or stack[-1][0] != '`':
                        return f"Template stack mismatch at line {line}"
                    stack.pop()
                    i += 1
                    prev_sig = 'TPL'
                    break
                if src[i] == '$' and i + 1 < n and src[i + 1] == '{':
                    stack.append(('${', line))
                    i += 2
                    prev_sig = '{'
                    break
                i += 1
            else:
                return f"Unclosed template literal after interpolation around line {line}"
            continue
        if ch == '/' and can_start_regex():
            start_ln = line
            i += 1
            in_cc = False
            while i < n:
                rc = src[i]
                if rc == '\\':
                    i += 2
                    continue
                if rc == '\n':
                    return f"Unterminated regex literal at line {start_ln}"
                if rc == '[':
                    in_cc = True
                elif rc == ']':
                    in_cc = False
                elif rc == '/' and not in_cc:
                    i += 1
                    while i < n and src[i].isalpha():
                        i += 1
                    prev_sig = 'RE'
                    break
                i += 1
            continue
        if ch in '([{':
            stack.append((ch, line))
            prev_sig = ch
            i += 1
            continue
        if ch in ')]}':
            expected = {')': '(', ']': '[', '}': '{'}[ch]
            if not stack or stack[-1][0] != expected:
                return f"Delimiter mismatch at line {line}: got '{ch}', stack top={stack[-3:]}"
            stack.pop()
            prev_sig = ch
            i += 1
            continue
        if ch.isalpha() or ch in '_$':
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in '_$'):
                j += 1
            prev_sig = src[i:j]
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in '._'):
                j += 1
            prev_sig = 'NUM'
            i = j
            continue
        prev_sig = ch
        i += 1

    if stack:
        return f"Unclosed delimiters at EOF: {stack[-5:]}"
    return None

js_err = scan_js_balance(js_text)
print(f"Full {len(js_text.splitlines())}-line JS lexical/delimiter/template check:", js_err or "OK (stack=0)")
if js_err:
    sys.exit(1)
