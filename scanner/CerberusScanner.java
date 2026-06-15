// CerberusScanner.java — Java 17 SAST CLI (OpenJDK).
// Usage: java -jar CerberusScanner.jar --path <dir> --lang <java|php|python|all> --output <file.json>
import java.io.*; import java.nio.file.*; import java.util.*; import java.util.regex.*;
import rules.RuleRegistry;

public class CerberusScanner {
    public static void main(String[] args) throws Exception {
        Map<String,String> a = new HashMap<>();
        for (int i = 0; i < args.length - 1; i++) if (args[i].startsWith("--")) a.put(args[i].substring(2), args[i+1]);
        String path = a.getOrDefault("path", ".");
        String lang = a.getOrDefault("lang", "all");
        String out  = a.getOrDefault("output", "report.json");

        long t0 = System.currentTimeMillis();
        List<Map<String,Object>> findings = new ArrayList<>();
        int[] counts = new int[5]; // crit,high,med,low,info
        int[] fileLine = new int[]{0,0};

        if (Files.exists(Paths.get(path))) {
            Files.walk(Paths.get(path))
                .filter(Files::isRegularFile)
                .filter(p -> matchLang(p.toString(), lang))
                .forEach(p -> { try { scanFile(p, findings, counts, fileLine); } catch (Exception ignored) {} });
        }

        double score = Math.max(0, Math.min(100, 100 - counts[0]*20 - counts[1]*10 - counts[2]*5 - counts[3]*2 - counts[4]*0.5));
        long dur = System.currentTimeMillis() - t0;

        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"scan_id\": \"").append(UUID.randomUUID()).append("\",\n");
        sb.append("  \"timestamp\": \"").append(java.time.Instant.now()).append("\",\n");
        sb.append("  \"engine_version\": \"1.0.0\",\n");
        sb.append("  \"files_scanned\": ").append(fileLine[0]).append(",\n");
        sb.append("  \"lines_scanned\": ").append(fileLine[1]).append(",\n");
        sb.append("  \"duration_ms\": ").append(dur).append(",\n");
        sb.append("  \"score\": ").append(score).append(",\n");
        sb.append("  \"summary\": { \"critical\":").append(counts[0])
          .append(", \"high\":").append(counts[1])
          .append(", \"medium\":").append(counts[2])
          .append(", \"low\":").append(counts[3])
          .append(", \"info\":").append(counts[4])
          .append(", \"total\":").append(counts[0]+counts[1]+counts[2]+counts[3]+counts[4]).append(" },\n");
        sb.append("  \"findings\": [\n");
        for (int i = 0; i < findings.size(); i++) {
            Map<String,Object> f = findings.get(i);
            sb.append("    {");
            int j = 0;
            for (Map.Entry<String,Object> e : f.entrySet()) {
                if (j++ > 0) sb.append(", ");
                sb.append("\"").append(e.getKey()).append("\": ");
                Object v = e.getValue();
                if (v instanceof Number) sb.append(v);
                else sb.append("\"").append(String.valueOf(v).replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r").replace("\t","\\t")).append("\"");
            }
            sb.append("}").append(i < findings.size()-1 ? "," : "").append("\n");
        }
        sb.append("  ]\n}\n");
        Files.writeString(Paths.get(out), sb.toString());
        System.out.println("Scan complete: " + findings.size() + " findings, score=" + score);
    }

    static boolean matchLang(String p, String lang) {
        String pLower = p.toLowerCase();
        if ("java".equalsIgnoreCase(lang)) return pLower.endsWith(".java");
        if ("php".equalsIgnoreCase(lang))  return pLower.endsWith(".php");
        if ("python".equalsIgnoreCase(lang)) return pLower.endsWith(".py");
        if ("javascript".equalsIgnoreCase(lang)) return pLower.endsWith(".js") || pLower.endsWith(".ts");
        if ("go".equalsIgnoreCase(lang)) return pLower.endsWith(".go");
        int lastDot = pLower.lastIndexOf('.');
        if (lastDot == -1) return false;
        String ext = pLower.substring(lastDot + 1);
        return Arrays.asList("java","php","py","js","ts","go","html","xml","json","yml","yaml","properties","ini","conf","sh","bat","cmd").contains(ext);
    }

    static void scanFile(Path p, List<Map<String,Object>> findings, int[] counts, int[] fileLine) {
        fileLine[0]++;
        try (BufferedReader br = Files.newBufferedReader(p)) {
            String line;
            int i = 0;
            while ((line = br.readLine()) != null) {
                fileLine[1]++;
                for (RuleRegistry.Rule r : RuleRegistry.RULES) {
                    if (r.pattern.matcher(line).find()) {
                        Map<String,Object> f = new LinkedHashMap<>();
                        f.put("rule_id", r.id); f.put("title", r.title); f.put("severity", r.severity);
                        f.put("owasp", r.owasp); f.put("cwe", r.cwe);
                        f.put("file", p.toString().replace("\\", "/"));
                        f.put("line_start", i+1); f.put("line_end", i+1);
                        f.put("code_snippet", line.strip());
                        f.put("remediation", r.remediation);
                        findings.add(f);
                        int idx = "critical".equals(r.severity)?0:"high".equals(r.severity)?1:"medium".equals(r.severity)?2:"low".equals(r.severity)?3:4;
                        counts[idx]++;
                    }
                }
                i++;
            }
        } catch (Exception ignored) {}
    }
}
