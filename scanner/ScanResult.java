// ScanResult.java — POJO for a single SAST finding.
public class ScanResult {
    public String ruleId, title, severity, owasp, cwe, file, codeSnippet, remediation;
    public int lineStart, lineEnd;
}
