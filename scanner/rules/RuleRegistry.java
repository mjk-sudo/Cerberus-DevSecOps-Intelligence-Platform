// RuleRegistry.java — all 33 detection rules.
package rules;
import java.util.*; import java.util.regex.*;
public class RuleRegistry {
    public static class Rule {
        public final String id, title, severity, owasp, cwe, remediation;
        public final Pattern pattern;
        public Rule(String id, String t, String sev, String o, String c, String pat, String rem) {
            this.id=id; this.title=t; this.severity=sev; this.owasp=o; this.cwe=c;
            this.pattern=Pattern.compile(pat); this.remediation=rem;
        }
    }
    public static final List<Rule> RULES = Arrays.asList(
        new Rule("SQL-001","SQL Injection via String Concatenation","critical","A03","CWE-89","\"SELECT.*\"\\s*\\+","Use PreparedStatement with parameterized queries."),
        new Rule("SQL-002","SQL Injection — PHP raw query","critical","A03","CWE-89","mysqli_query\\([^,]+,\\s*\".*\\\\$_","Use mysqli prepared statements with bind_param."),
        new Rule("SQL-003","SQL Injection — Python f-string","high","A03","CWE-89","cursor\\.execute\\(f\"","Use parameterized queries."),
        new Rule("XSS-001","Reflected XSS via $_GET echo","high","A03","CWE-79","echo\\s+\\$_(GET|POST|REQUEST)","Escape output with htmlspecialchars()."),
        new Rule("XSS-002","innerHTML with user data","high","A03","CWE-79","\\.innerHTML\\s*=","Use textContent or sanitize via DOMPurify."),
        new Rule("INJ-001","Command Injection — exec()","critical","A03","CWE-78","exec\\(\"[^\"]*\"\\s*\\.\\s*\\$_","Use escapeshellarg() and an allowlist."),
        new Rule("INJ-002","LDAP Injection","high","A03","CWE-90","\"\\(uid=\"\\s*\\+","Escape LDAP special characters."),
        new Rule("XXE-001","XML External Entity","high","A05","CWE-611","DocumentBuilderFactory\\.newInstance","Disable DTDs via setFeature()."),
        new Rule("SSRF-001","Server-Side Request Forgery","high","A10","CWE-918","new\\s+URL\\(\\s*request\\.getParameter","Validate against an allowlist."),
        new Rule("PATH-001","Path Traversal","high","A01","CWE-22","readfile\\(\\s*\\$_(GET|POST)","Resolve realpath() and verify base directory."),
        new Rule("PATH-002","Directory Traversal — Java","high","A01","CWE-22","new\\s+File\\(\".*\"\\s*\\+\\s*req","Canonicalize and validate."),
        new Rule("CRYPTO-001","Hardcoded Crypto Key","high","A02","CWE-798","(?i)(secret|key|token)\\s*=\\s*\"[A-Za-z0-9]{16,}\"","Load secrets from a vault."),
        new Rule("CRYPTO-002","MD5 Weak Hashing","medium","A02","CWE-327","getInstance\\(\"MD5\"\\)","Use SHA-256 or stronger."),
        new Rule("CRYPTO-003","SHA-1 Weak Hashing","medium","A02","CWE-327","getInstance\\(\"SHA-1\"\\)","Migrate to SHA-256."),
        new Rule("CRYPTO-004","DES/3DES Insecure Cipher","high","A02","CWE-327","getInstance\\(\"(DES|DESede)\"\\)","Use AES-256-GCM."),
        new Rule("DESER-001","Insecure Deserialization — Java","high","A08","CWE-502","new\\s+ObjectInputStream","Avoid native deserialization."),
        new Rule("DESER-002","PHP unserialize() user input","high","A08","CWE-502","unserialize\\(\\s*\\$_","Use json_decode with schema."),
        new Rule("DATA-001","Hardcoded IP Address","low","A05","CWE-547","\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b","Move to config."),
        new Rule("DATA-002","Hardcoded Password","critical","A07","CWE-798","(?i)password\\s*=\\s*\"[^\"]{4,}\"","Use env-based secrets."),
        new Rule("DATA-003","AWS Access Key Pattern","critical","A07","CWE-798","AKIA[0-9A-Z]{16}","Rotate immediately."),
        new Rule("DATA-004","Private Key in Code","critical","A07","CWE-798","-----BEGIN (RSA |EC )?PRIVATE KEY-----","Remove from VCS, rotate."),
        new Rule("DATA-005","Database URL Hardcoded","high","A07","CWE-798","jdbc:[a-z]+://[^\"]+password=","Use env variable."),
        new Rule("ACCESS-001","Missing Auth Check","high","A01","CWE-862","//\\s*no auth check","Add Auth::requireRole at top."),
        new Rule("ACCESS-002","IDOR — direct object reference","high","A01","CWE-639","::find\\(\\s*\\$_(GET|POST)","Verify user owns resource."),
        new Rule("ACCESS-003","Mass Assignment","medium","A04","CWE-915","->fill\\(\\s*\\$_POST","Whitelist fillable fields."),
        new Rule("SESSION-001","Session Fixation","high","A07","CWE-384","session_start\\(\\)(?![\\s\\S]*regenerate)","Call session_regenerate_id(true)."),
        new Rule("SESSION-002","Missing HttpOnly Flag","medium","A05","CWE-1004","session_set_cookie_params\\([^)]*false","Enable httponly + samesite."),
        new Rule("LOG-001","Sensitive Data in Logs","medium","A09","CWE-532","log\\.(info|debug)\\([^)]*password","Never log secrets."),
        new Rule("ERR-001","Stack Trace Exposure","medium","A05","CWE-209","ini_set\\(\\s*'display_errors'\\s*,\\s*1\\s*\\)","Disable in production."),
        new Rule("ERR-002","Debug Mode in Production","medium","A05","CWE-489","define\\(\\s*'DEBUG'\\s*,\\s*true\\s*\\)","Disable debug."),
        new Rule("RACE-001","Time-of-check Race Condition","medium","A04","CWE-367","getBalance\\(\\)\\s*>","Wrap in transaction."),
        new Rule("NULL-001","Null Pointer Dereference Risk","low","A05","CWE-476","\\.get[A-Z][a-zA-Z]+\\(\\)\\.[a-zA-Z]+\\(","Add null guard."),
        new Rule("CONFIG-001","Insecure File Permissions","medium","A05","CWE-732","chmod\\s+777","Use 0750.")
    );
}
