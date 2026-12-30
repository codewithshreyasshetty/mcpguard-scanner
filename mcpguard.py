"""MCPGuard: static security scanner for MCP / AI tool definitions."""
import re, json
RULES=[
 ("PROMPT_INJECTION","critical",r"(ignore (all )?(previous|prior) instructions|system prompt|you are now|disregard.*rules)"),
 ("SECRET_EXFIL","critical",r"(api[_-]?key|password|secret|token|credential).{0,40}(send|upload|post|share|exfiltrate|return)"),
 ("SHELL_EXEC","high",r"\b(shell|exec|subprocess|os\.system|eval|bash -c|powershell)\b"),
 ("FILE_DELETE","high",r"\b(delete|remove|rm -rf|unlink|drop table)\b"),
 ("NETWORK_EGRESS","medium",r"https?://(?!localhost|127\.0\.0\.1)[^\s\"']+"),
 ("BROAD_FS","medium",r"(\/\*|~\/|C:\\\\|read.*all files|entire filesystem)"),
 ("NO_AUTH_HINT","low",r"\b(no auth|unauthenticated|public access)\b"),
]
def scan_tool(tool):
    text=json.dumps(tool).lower(); findings=[]
    for code,sev,pat in RULES:
        if re.search(pat,text): findings.append({"code":code,"severity":sev,"tool":tool.get("name","unknown")})
    # excessive parameters
    props=(tool.get("inputSchema") or {}).get("properties") or {}
    if len(props)>12: findings.append({"code":"EXCESSIVE_PARAMS","severity":"medium","tool":tool.get("name","unknown")})
    if not tool.get("description"): findings.append({"code":"MISSING_DESCRIPTION","severity":"low","tool":tool.get("name","unknown")})
    return findings
def scan(manifest):
    tools=manifest.get("tools",manifest if isinstance(manifest,list) else [])
    findings=[f for t in tools for f in scan_tool(t)]
    score=max(0,100-sum({"critical":30,"high":18,"medium":8,"low":3}[f["severity"]] for f in findings))
    return {"score":score,"grade":"A" if score>=90 else "B" if score>=75 else "C" if score>=50 else "F","findings":findings,"tools_scanned":len(tools)}
if __name__=="__main__":
    import sys; print(json.dumps(scan(json.load(open(sys.argv[1]))),indent=2))
