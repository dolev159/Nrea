// NREA application-side manifest verifier for Java 21+ (JDK standard library only).
//
// Verifies nrea-manifest.json (file presence, size, SHA-256, unexpected files) and,
// when present, nrea-manifest.sig.json (Ed25519 over the canonical manifest bytes).
//
// Canonical manifest bytes (verified against crates/nrea-integrity/src/manifest.rs):
//   serde_json::to_string_pretty of the Manifest struct, with files sorted by path
//   (UTF-8 byte order), file_count and total_bytes recomputed, followed by "\n".
//   Field order is fixed: schema_version, algorithm, file_count, total_bytes, files;
//   each file record is path, size, sha256.
//
// CLI:
//   java NreaManifestVerifier.java <artifact-dir> [options]
//
// Exit codes: 0 ok, 1 verification failed, 2 usage/error.

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class NreaManifestVerifier {
    public static final String MANIFEST_FILE = "nrea-manifest.json";
    public static final String SIGNATURE_FILE = "nrea-manifest.sig.json";
    public static final String METADATA_PREFIX = "nrea-";

    private static final long MAX_MANIFEST_BYTES = 16L * 1024 * 1024;
    private static final long MAX_SIGNATURE_BYTES = 1024L * 1024;
    private static final long MAX_KEY_FILE_BYTES = 1024L * 1024;
    private static final int MAX_DEPTH = 32;
    private static final int MAX_FILES = 20_000;
    private static final long MAX_TOTAL_BYTES = 4L * 1024 * 1024 * 1024;
    private static final int MAX_JSON_DEPTH = 64;
    private static final int MAX_PATH_LENGTH = 4096;
    private static final int MAX_ISSUES = 10_000;

    // DER SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
    private static final byte[] ED25519_SPKI_PREFIX = hexToBytes("302a300506032b6570032100");

    private static final String USAGE = """
            Usage: java NreaManifestVerifier.java <artifact-dir> [options]

            Options:
              --manifest <path>          Manifest file (default: <artifact-dir>/nrea-manifest.json)
              --signature <path>         Detached signature envelope (default: <artifact-dir>/nrea-manifest.sig.json)
              --public-key <spec>        Trusted Ed25519 public key: 64-char hex or path to hex/JSON key file
              --public-key-hex <hex>     Trusted Ed25519 public key as 64-char hex
              --require-signature        Require a valid signature and trusted public key
              --json                     Print the verification report as JSON
              -h, --help                 Show this help

            Exit codes: 0 ok, 1 verification failed, 2 usage or IO error.
            """;

    private NreaManifestVerifier() {
    }

    public static final class Issue {
        public final String kind;
        public final String path;
        public final String detail;

        Issue(String kind, String path, String detail) {
            this.kind = kind;
            this.path = path;
            this.detail = detail;
        }
    }

    public static final class Result {
        public boolean ok;
        public boolean manifestPresent;
        public boolean manifestOk;
        public boolean signaturePresent;
        public Boolean signatureOk;
        public Boolean signatureTrusted;
        public int filesExpected;
        public int filesVerified;
        public int filesMissing;
        public int filesModified;
        public int filesUnexpected;
        public boolean walkTruncated;
        public final List<Issue> issues = new ArrayList<>();
        public final List<String> notes = new ArrayList<>();
    }

    private record FileEntry(String path, long size, String sha256) {
    }

    private record Manifest(List<FileEntry> files) {
    }

    private record JsonNumber(String raw) {
    }

    private static final class JsonException extends Exception {
        private static final long serialVersionUID = 1L;

        JsonException(String message) {
            super(message);
        }
    }

    /** Minimal strict, bounded JSON parser (objects, arrays, strings, numbers, booleans, null). */
    private static final class JsonParser {
        private final String text;
        private int pos;
        private int depth;

        private JsonParser(String text) {
            this.text = text;
        }

        static Object parse(byte[] bytes) throws JsonException {
            final String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes))
                        .toString();
            } catch (CharacterCodingException e) {
                throw new JsonException("invalid UTF-8");
            }
            if (text.startsWith("\uFEFF")) {
                throw new JsonException("unexpected UTF-8 BOM");
            }
            JsonParser parser = new JsonParser(text);
            parser.skipWs();
            if (parser.pos >= text.length()) {
                throw new JsonException("empty JSON document");
            }
            Object value = parser.parseValue();
            parser.skipWs();
            if (parser.pos != text.length()) {
                throw new JsonException("trailing data after JSON value");
            }
            return value;
        }

        private void skipWs() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private Object parseValue() throws JsonException {
            if (pos >= text.length()) {
                throw new JsonException("unexpected end of JSON");
            }
            char c = text.charAt(pos);
            switch (c) {
                case '{':
                    return parseObject();
                case '[':
                    return parseArray();
                case '"':
                    return parseString();
                case 't':
                    expectLiteral("true");
                    return Boolean.TRUE;
                case 'f':
                    expectLiteral("false");
                    return Boolean.FALSE;
                case 'n':
                    expectLiteral("null");
                    return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return parseNumber();
                    }
                    throw new JsonException("unexpected character in JSON");
            }
        }

        private void expectLiteral(String literal) throws JsonException {
            if (!text.startsWith(literal, pos)) {
                throw new JsonException("invalid JSON literal");
            }
            pos += literal.length();
        }

        private Map<String, Object> parseObject() throws JsonException {
            depth++;
            if (depth > MAX_JSON_DEPTH) {
                throw new JsonException("JSON nesting too deep");
            }
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < text.length() && text.charAt(pos) == '}') {
                pos++;
                depth--;
                return map;
            }
            while (true) {
                skipWs();
                if (pos >= text.length() || text.charAt(pos) != '"') {
                    throw new JsonException("expected object key string");
                }
                String key = parseString();
                if (map.containsKey(key)) {
                    throw new JsonException("duplicate object key");
                }
                skipWs();
                if (pos >= text.length() || text.charAt(pos) != ':') {
                    throw new JsonException("expected ':' after object key");
                }
                pos++;
                skipWs();
                Object value = parseValue();
                map.put(key, value);
                skipWs();
                if (pos >= text.length()) {
                    throw new JsonException("unterminated object");
                }
                char c = text.charAt(pos);
                if (c == ',') {
                    pos++;
                    continue;
                }
                if (c == '}') {
                    pos++;
                    depth--;
                    return map;
                }
                throw new JsonException("expected ',' or '}' in object");
            }
        }

        private List<Object> parseArray() throws JsonException {
            depth++;
            if (depth > MAX_JSON_DEPTH) {
                throw new JsonException("JSON nesting too deep");
            }
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < text.length() && text.charAt(pos) == ']') {
                pos++;
                depth--;
                return list;
            }
            while (true) {
                skipWs();
                list.add(parseValue());
                skipWs();
                if (pos >= text.length()) {
                    throw new JsonException("unterminated array");
                }
                char c = text.charAt(pos);
                if (c == ',') {
                    pos++;
                    continue;
                }
                if (c == ']') {
                    pos++;
                    depth--;
                    return list;
                }
                throw new JsonException("expected ',' or ']' in array");
            }
        }

        private String parseString() throws JsonException {
            pos++; // opening quote
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= text.length()) {
                    throw new JsonException("unterminated string");
                }
                char c = text.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new JsonException("unescaped control character in string");
                }
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                if (pos >= text.length()) {
                    throw new JsonException("unterminated escape sequence");
                }
                char esc = text.charAt(pos++);
                switch (esc) {
                    case '"':
                        sb.append('"');
                        break;
                    case '\\':
                        sb.append('\\');
                        break;
                    case '/':
                        sb.append('/');
                        break;
                    case 'b':
                        sb.append('\b');
                        break;
                    case 'f':
                        sb.append('\f');
                        break;
                    case 'n':
                        sb.append('\n');
                        break;
                    case 'r':
                        sb.append('\r');
                        break;
                    case 't':
                        sb.append('\t');
                        break;
                    case 'u': {
                        char unit = parseHex4();
                        if (Character.isHighSurrogate(unit)) {
                            if (pos + 1 < text.length() && text.charAt(pos) == '\\'
                                    && text.charAt(pos + 1) == 'u') {
                                pos += 2;
                                char low = parseHex4();
                                if (!Character.isLowSurrogate(low)) {
                                    throw new JsonException("invalid surrogate pair in string");
                                }
                                sb.append(unit).append(low);
                            } else {
                                throw new JsonException("unpaired surrogate in string");
                            }
                        } else if (Character.isLowSurrogate(unit)) {
                            throw new JsonException("unpaired surrogate in string");
                        } else {
                            sb.append(unit);
                        }
                        break;
                    }
                    default:
                        throw new JsonException("invalid escape sequence in string");
                }
            }
        }

        private char parseHex4() throws JsonException {
            if (pos + 4 > text.length()) {
                throw new JsonException("truncated unicode escape");
            }
            int value = 0;
            for (int i = 0; i < 4; i++) {
                char h = text.charAt(pos++);
                int d;
                if (h >= '0' && h <= '9') {
                    d = h - '0';
                } else if (h >= 'a' && h <= 'f') {
                    d = h - 'a' + 10;
                } else if (h >= 'A' && h <= 'F') {
                    d = h - 'A' + 10;
                } else {
                    throw new JsonException("invalid unicode escape");
                }
                value = (value << 4) | d;
            }
            return (char) value;
        }

        private JsonNumber parseNumber() throws JsonException {
            int start = pos;
            if (text.charAt(pos) == '-') {
                pos++;
                if (pos >= text.length()) {
                    throw new JsonException("invalid number");
                }
            }
            char c = text.charAt(pos);
            if (c == '0') {
                pos++;
            } else if (c >= '1' && c <= '9') {
                pos++;
                while (pos < text.length() && isDigit(text.charAt(pos))) {
                    pos++;
                }
            } else {
                throw new JsonException("invalid number");
            }
            if (pos < text.length() && text.charAt(pos) == '.') {
                pos++;
                if (pos >= text.length() || !isDigit(text.charAt(pos))) {
                    throw new JsonException("invalid number fraction");
                }
                while (pos < text.length() && isDigit(text.charAt(pos))) {
                    pos++;
                }
            }
            if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
                pos++;
                if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= text.length() || !isDigit(text.charAt(pos))) {
                    throw new JsonException("invalid number exponent");
                }
                while (pos < text.length() && isDigit(text.charAt(pos))) {
                    pos++;
                }
            }
            return new JsonNumber(text.substring(start, pos));
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }
    }

    private static String requireString(Map<String, Object> obj, String key) throws JsonException {
        Object v = obj.get(key);
        if (!(v instanceof String s)) {
            throw new JsonException("missing or non-string field: " + key);
        }
        return s;
    }

    private static long requireNonNegativeLong(Map<String, Object> obj, String key) throws JsonException {
        Object v = obj.get(key);
        if (!(v instanceof JsonNumber n)) {
            throw new JsonException("missing or non-integer field: " + key);
        }
        String raw = n.raw();
        if (!raw.matches("0|[1-9][0-9]*")) {
            throw new JsonException("field is not a non-negative integer: " + key);
        }
        BigInteger value = new BigInteger(raw);
        if (value.bitLength() > 63) {
            throw new JsonException("integer field out of range: " + key);
        }
        return value.longValue();
    }

    private static boolean isHexOfLength(String value, int length) {
        if (value == null || value.length() != length) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static boolean isWindowsReservedName(String segment) {
        int dot = segment.indexOf('.');
        String base = dot >= 0 ? segment.substring(0, dot) : segment;
        base = base.replaceAll("[ ]+$", "").toUpperCase(Locale.ROOT);
        if (base.equals("CON") || base.equals("PRN") || base.equals("AUX") || base.equals("NUL")) {
            return true;
        }
        if (base.length() == 4 && (base.startsWith("COM") || base.startsWith("LPT"))) {
            char d = base.charAt(3);
            return d >= '1' && d <= '9';
        }
        return false;
    }

    public static boolean isSafeManifestPath(String p) {
        if (p == null || p.isEmpty() || p.length() > MAX_PATH_LENGTH) {
            return false;
        }
        if (p.indexOf('\\') >= 0 || p.indexOf('\0') >= 0 || p.indexOf(':') >= 0) {
            return false;
        }
        if (p.startsWith("/")) {
            return false;
        }
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) {
                return false;
            }
        }
        String[] parts = p.split("/", -1);
        for (String seg : parts) {
            if (seg.isEmpty() || seg.equals(".") || seg.equals("..")) {
                return false;
            }
            if (seg.endsWith(".") || seg.endsWith(" ")) {
                return false;
            }
            if (isWindowsReservedName(seg)) {
                return false;
            }
        }
        return true;
    }

    private static int compareUtf8(String a, String b) {
        byte[] ab = a.getBytes(StandardCharsets.UTF_8);
        byte[] bb = b.getBytes(StandardCharsets.UTF_8);
        int n = Math.min(ab.length, bb.length);
        for (int i = 0; i < n; i++) {
            int x = ab[i] & 0xff;
            int y = bb[i] & 0xff;
            if (x != y) {
                return Integer.compare(x, y);
            }
        }
        return Integer.compare(ab.length, bb.length);
    }

    private static void appendJsonString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    sb.append("\\\"");
                    break;
                case '\\':
                    sb.append("\\\\");
                    break;
                case '\b':
                    sb.append("\\b");
                    break;
                case '\f':
                    sb.append("\\f");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        sb.append('"');
    }

    /** Canonical manifest bytes matching nrea-integrity canonical_manifest_bytes (serde_json pretty). */
    public static byte[] canonicalManifestBytes(Manifest manifest) {
        List<FileEntry> sorted = new ArrayList<>(manifest.files());
        sorted.sort((a, b) -> compareUtf8(a.path(), b.path()));
        long totalBytes = 0;
        for (FileEntry f : sorted) {
            totalBytes = Math.addExact(totalBytes, f.size());
        }
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"schema_version\": \"1.0\",\n");
        sb.append("  \"algorithm\": \"sha256\",\n");
        sb.append("  \"file_count\": ").append(sorted.size()).append(",\n");
        sb.append("  \"total_bytes\": ").append(totalBytes).append(",\n");
        if (sorted.isEmpty()) {
            sb.append("  \"files\": []\n");
        } else {
            sb.append("  \"files\": [\n");
            for (int i = 0; i < sorted.size(); i++) {
                FileEntry f = sorted.get(i);
                sb.append("    {\n");
                sb.append("      \"path\": ");
                appendJsonString(sb, f.path());
                sb.append(",\n");
                sb.append("      \"size\": ").append(f.size()).append(",\n");
                sb.append("      \"sha256\": ");
                appendJsonString(sb, f.sha256());
                sb.append("\n    }");
                if (i + 1 < sorted.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ]\n");
        }
        sb.append("}\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] hexToBytes(String hex) {
        if ((hex.length() & 1) != 0) {
            throw new IllegalArgumentException("odd hex length");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("invalid hex");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xf, 16));
            sb.append(Character.forDigit(b & 0xf, 16));
        }
        return sb.toString();
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return bytesToHex(md.digest(data));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] readRegularBounded(Path path, long maxBytes, String label) throws IOException {
        BasicFileAttributes attrs;
        try {
            attrs = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            throw new IOException("cannot stat " + label + ": " + e.getMessage());
        }
        if (attrs.isSymbolicLink() || !attrs.isRegularFile()) {
            throw new IOException(label + " is not a regular file");
        }
        if (attrs.size() > maxBytes) {
            throw new IOException(label + " exceeds size limit (" + maxBytes + " bytes)");
        }
        try (InputStream in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] data = in.readNBytes((int) Math.min(maxBytes + 1, Integer.MAX_VALUE));
            if (data.length > maxBytes) {
                throw new IOException(label + " exceeds size limit (" + maxBytes + " bytes)");
            }
            return data;
        }
    }

    public static String loadPublicKeyHex(String spec) throws IOException {
        if (spec == null) {
            throw new IOException("public key is missing");
        }
        String trimmed = spec.trim();
        if (isHexOfLength(trimmed, 64)) {
            return trimmed.toLowerCase(Locale.ROOT);
        }
        Path path = Paths.get(trimmed);
        byte[] bytes = readRegularBounded(path, MAX_KEY_FILE_BYTES, "public key file");
        String text = new String(bytes, StandardCharsets.UTF_8).trim();
        if (isHexOfLength(text, 64)) {
            return text.toLowerCase(Locale.ROOT);
        }
        Object parsed;
        try {
            parsed = JsonParser.parse(bytes);
        } catch (JsonException e) {
            throw new IOException("cannot parse public key file: " + e.getMessage());
        }
        if (!(parsed instanceof Map<?, ?> obj)) {
            throw new IOException("public key file is not a JSON object");
        }
        Object pk = obj.get("public_key");
        if (!(pk instanceof String s)) {
            throw new IOException("public key file has no public_key field");
        }
        String key = s.trim();
        if (!isHexOfLength(key, 64)) {
            throw new IOException("public key is not 64 hex characters (32 bytes)");
        }
        return key.toLowerCase(Locale.ROOT);
    }

    private static Manifest parseManifest(byte[] bytes, Result result) {
        Object parsed;
        try {
            parsed = JsonParser.parse(bytes);
        } catch (JsonException e) {
            addIssue(result, "manifest_invalid", MANIFEST_FILE, "cannot parse manifest: " + e.getMessage());
            return null;
        }
        if (!(parsed instanceof Map<?, ?> rawObj)) {
            addIssue(result, "manifest_invalid", MANIFEST_FILE, "manifest must be a JSON object");
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) rawObj;
        int before = result.issues.size();
        long fileCount;
        long totalBytes;
        try {
            String schema = requireString(obj, "schema_version");
            if (!schema.equals("1.0")) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "unsupported manifest schema_version " + quoteForMessage(schema));
            }
            String algorithm = requireString(obj, "algorithm");
            if (!algorithm.equals("sha256")) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "unsupported manifest algorithm " + quoteForMessage(algorithm));
            }
            fileCount = requireNonNegativeLong(obj, "file_count");
            totalBytes = requireNonNegativeLong(obj, "total_bytes");
        } catch (JsonException e) {
            addIssue(result, "manifest_invalid", MANIFEST_FILE, e.getMessage());
            return null;
        }
        Object filesObj = obj.get("files");
        if (!(filesObj instanceof List<?> filesList)) {
            addIssue(result, "manifest_invalid", MANIFEST_FILE, "manifest files must be an array");
            return null;
        }
        List<FileEntry> files = new ArrayList<>();
        Set<String> seen = new java.util.HashSet<>();
        for (int i = 0; i < filesList.size(); i++) {
            Object recObj = filesList.get(i);
            if (!(recObj instanceof Map<?, ?> recRaw)) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE, "files[" + i + "] is not an object");
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> rec = (Map<String, Object>) recRaw;
            Object pObj = rec.get("path");
            if (!(pObj instanceof String path) || !isSafeManifestPath(path)) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "files[" + i + "] has an unsafe or invalid path");
                continue;
            }
            long size;
            try {
                size = requireNonNegativeLong(rec, "size");
            } catch (JsonException e) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "files[" + i + "] (" + path + ") has an invalid size");
                continue;
            }
            Object shaObj = rec.get("sha256");
            if (!(shaObj instanceof String sha) || !isHexOfLength(sha, 64)) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "files[" + i + "] (" + path + ") has an invalid sha256");
                continue;
            }
            if (!seen.add(path)) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE, "duplicate manifest entry for " + path);
                continue;
            }
            files.add(new FileEntry(path, size, sha));
        }
        if (result.issues.size() == before) {
            if (fileCount != files.size()) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "manifest file_count " + fileCount + " does not match files length " + files.size());
            }
            long computedTotal = 0;
            boolean overflow = false;
            for (FileEntry entry : files) {
                try {
                    computedTotal = Math.addExact(computedTotal, entry.size());
                } catch (ArithmeticException e) {
                    overflow = true;
                    break;
                }
            }
            if (overflow) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE, "manifest total_bytes overflow");
            } else if (totalBytes != computedTotal) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE,
                        "manifest total_bytes " + totalBytes + " does not match sum of file sizes " + computedTotal);
            }
        }
        if (result.issues.size() != before) {
            return null;
        }
        return new Manifest(List.copyOf(files));
    }

    private static String quoteForMessage(String value) {
        StringBuilder sb = new StringBuilder();
        appendJsonString(sb, value);
        return sb.toString();
    }

    private static boolean isMetadataFile(String relPath) {
        return !relPath.contains("/") && relPath.startsWith(METADATA_PREFIX);
    }

    private static final class WalkState {
        final List<String> relPaths = new ArrayList<>();
        boolean truncated;
        String truncationDetail;
    }

    private static void walkFiles(Path rootReal, Path dir, String relPrefix, int depth, WalkState state)
            throws IOException {
        List<Path> entries = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path entry : stream) {
                entries.add(entry);
            }
        }
        entries.sort(Comparator.comparing(p -> p.getFileName().toString()));
        for (Path entry : entries) {
            if (state.truncated) {
                return;
            }
            String name = entry.getFileName().toString();
            String rel = relPrefix.isEmpty() ? name : relPrefix + "/" + name;
            BasicFileAttributes attrs;
            try {
                attrs = Files.readAttributes(entry, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (IOException e) {
                continue;
            }
            if (attrs.isSymbolicLink()) {
                continue; // never follow symlinks or reparse points
            }
            if (attrs.isDirectory()) {
                if (relPrefix.isEmpty() && name.equalsIgnoreCase(".git")) {
                    continue;
                }
                int nextDepth = depth + 1;
                if (nextDepth > MAX_DEPTH) {
                    state.truncated = true;
                    state.truncationDetail = "artifact walk exceeded max depth " + MAX_DEPTH;
                    return;
                }
                walkFiles(rootReal, entry, rel, nextDepth, state);
            } else if (attrs.isRegularFile()) {
                if (isMetadataFile(rel)) {
                    continue;
                }
                if (state.relPaths.size() >= MAX_FILES) {
                    state.truncated = true;
                    state.truncationDetail = "artifact walk exceeded max files " + MAX_FILES;
                    return;
                }
                // Guard against path escapes through platform-specific links.
                Path real;
                try {
                    real = entry.toRealPath();
                } catch (IOException e) {
                    continue;
                }
                if (!real.startsWith(rootReal)) {
                    continue;
                }
                state.relPaths.add(rel);
            }
        }
    }

    private static void addIssue(Result result, String kind, String path, String detail) {
        if (result.issues.size() >= MAX_ISSUES) {
            return;
        }
        result.issues.add(new Issue(kind, path, detail));
    }

    public static Result verifyArtifact(Path artifactDir, String publicKeySpec, boolean requireSignature)
            throws IOException {
        return verifyArtifact(artifactDir, null, null, publicKeySpec, requireSignature);
    }

    public static Result verifyArtifact(
            Path artifactDir,
            Path manifestOverride,
            Path signatureOverride,
            String publicKeySpec,
            boolean requireSignature) throws IOException {
        if (artifactDir == null) {
            throw new IllegalArgumentException("artifact directory is required");
        }
        Path rootAbs = artifactDir.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(rootAbs)) {
            throw new IOException("refusing to verify a symlink or reparse point root");
        }
        if (!Files.isDirectory(rootAbs, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("artifact directory does not exist: " + artifactDir);
        }
        Path rootReal = rootAbs.toRealPath();
        if (rootReal.getParent() == null) {
            throw new IOException("refusing to verify a filesystem root");
        }

        Result result = new Result();
        Path manifestPath = manifestOverride != null ? manifestOverride : rootReal.resolve(MANIFEST_FILE);
        Path sigPath = signatureOverride != null ? signatureOverride : rootReal.resolve(SIGNATURE_FILE);

        String trustedHex = null;
        String trustedKeyError = null;
        if (publicKeySpec != null && !publicKeySpec.isEmpty()) {
            try {
                trustedHex = loadPublicKeyHex(publicKeySpec);
            } catch (Exception e) {
                trustedKeyError = e.getMessage();
            }
        }

        byte[] manifestBytes = null;
        if (!Files.exists(manifestPath, LinkOption.NOFOLLOW_LINKS)) {
            addIssue(result, "manifest_invalid", MANIFEST_FILE, "manifest file is missing");
        } else {
            result.manifestPresent = true;
            try {
                manifestBytes = readRegularBounded(manifestPath, MAX_MANIFEST_BYTES, "manifest");
            } catch (IOException e) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE, e.getMessage());
            }
        }

        Manifest manifest = null;
        if (manifestBytes != null) {
            if (manifestBytes.length == 0) {
                addIssue(result, "manifest_invalid", MANIFEST_FILE, "manifest file is empty");
            } else {
                manifest = parseManifest(manifestBytes, result);
            }
        }
        result.manifestOk = manifest != null
                && result.issues.stream().noneMatch(i -> i.kind.equals("manifest_invalid"));

        if (result.manifestOk && manifest != null) {
            Map<String, FileEntry> expected = new LinkedHashMap<>();
            for (FileEntry f : manifest.files()) {
                expected.put(f.path(), f);
            }
            result.filesExpected = expected.size();

            WalkState state = new WalkState();
            walkFiles(rootReal, rootReal, "", 0, state);
            if (state.truncated) {
                result.walkTruncated = true;
                addIssue(result, "verification_incomplete", ".", state.truncationDetail);
                result.notes.add("Verification walk was truncated by policy limits; result is INCOMPLETE (not verified).");
            }

            Map<String, long[]> presentSizes = new LinkedHashMap<>();
            Map<String, String> presentHashes = new LinkedHashMap<>();
            long totalBytes = 0;
            for (String rel : state.relPaths) {
                Path abs = rootReal.resolve(rel);
                long size;
                String hash;
                try {
                    BasicFileAttributes attrs = Files.readAttributes(abs, BasicFileAttributes.class,
                            LinkOption.NOFOLLOW_LINKS);
                    if (!attrs.isRegularFile() || attrs.isSymbolicLink()) {
                        addIssue(result, "missing", rel, "unreadable file: not a regular file");
                        continue;
                    }
                    size = attrs.size();
                    if (size > MAX_TOTAL_BYTES || totalBytes + size > MAX_TOTAL_BYTES) {
                        result.walkTruncated = true;
                        addIssue(result, "verification_incomplete", rel,
                                "artifact exceeds max total bytes " + MAX_TOTAL_BYTES);
                        break;
                    }
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    long counted = 0;
                    byte[] buf = new byte[64 * 1024];
                    try (SeekableByteChannel ch = Files.newByteChannel(abs, Set.of(StandardOpenOption.READ,
                            LinkOption.NOFOLLOW_LINKS))) {
                        ByteBuffer bb = ByteBuffer.wrap(buf);
                        while (true) {
                            bb.clear();
                            int n = ch.read(bb);
                            if (n < 0) {
                                break;
                            }
                            counted += n;
                            if (counted > MAX_TOTAL_BYTES || totalBytes + counted > MAX_TOTAL_BYTES) {
                                result.walkTruncated = true;
                                addIssue(result, "verification_incomplete", rel,
                                        "artifact exceeds max total bytes " + MAX_TOTAL_BYTES);
                                break;
                            }
                            md.update(buf, 0, n);
                        }
                    }
                    if (result.walkTruncated) {
                        break;
                    }
                    size = counted;
                    totalBytes += counted;
                    hash = bytesToHex(md.digest());
                } catch (Exception e) {
                    addIssue(result, "missing", rel, "unreadable file: " + safeMessage(e));
                    continue;
                }
                presentSizes.put(rel, new long[] {size});
                presentHashes.put(rel, hash);
            }

            List<String> expectedKeys = new ArrayList<>(expected.keySet());
            expectedKeys.sort(NreaManifestVerifier::compareUtf8);
            for (String rel : expectedKeys) {
                FileEntry rec = expected.get(rel);
                if (!presentHashes.containsKey(rel)) {
                    result.filesMissing++;
                    addIssue(result, "missing", rel, "file listed in manifest is missing from artifact");
                    continue;
                }
                long actualSize = presentSizes.get(rel)[0];
                String actualHash = presentHashes.get(rel);
                if (actualSize != rec.size() || !actualHash.equalsIgnoreCase(rec.sha256())) {
                    result.filesModified++;
                    addIssue(result, "modified", rel,
                            "expected sha256 " + rec.sha256() + " (" + rec.size() + " bytes), found "
                                    + actualHash + " (" + actualSize + " bytes)");
                } else {
                    result.filesVerified++;
                }
            }

            List<String> presentKeys = new ArrayList<>(presentHashes.keySet());
            presentKeys.sort(NreaManifestVerifier::compareUtf8);
            for (String rel : presentKeys) {
                if (!expected.containsKey(rel)) {
                    result.filesUnexpected++;
                    addIssue(result, "unexpected", rel, "file is not listed in the manifest");
                }
            }
        }

        verifySignature(result, manifest, manifestBytes, sigPath, trustedHex, trustedKeyError, requireSignature);

        boolean sigFailure = Boolean.FALSE.equals(result.signatureOk)
                || Boolean.FALSE.equals(result.signatureTrusted)
                || (requireSignature && !Boolean.TRUE.equals(result.signatureTrusted))
                || trustedKeyError != null;
        boolean hasManifestInvalid = result.issues.stream().anyMatch(i -> i.kind.equals("manifest_invalid"));
        result.ok = result.manifestPresent
                && result.manifestOk
                && !result.walkTruncated
                && result.filesMissing == 0
                && result.filesModified == 0
                && result.filesUnexpected == 0
                && !sigFailure
                && !hasManifestInvalid;
        return result;
    }

    private static String safeMessage(Exception e) {
        String m = e.getMessage();
        return m == null ? e.getClass().getSimpleName() : m;
    }

    private static void verifySignature(
            Result result,
            Manifest manifest,
            byte[] manifestBytes,
            Path sigPath,
            String trustedHex,
            String trustedKeyError,
            boolean requireSignature) {
        if (trustedKeyError != null) {
            result.signatureTrusted = Boolean.FALSE;
            addIssue(result, "signature_invalid", SIGNATURE_FILE,
                    "cannot load trusted public key: " + trustedKeyError);
        }
        if (!Files.exists(sigPath, LinkOption.NOFOLLOW_LINKS)) {
            if (requireSignature) {
                addIssue(result, "unsigned", SIGNATURE_FILE,
                        "policy requires a signed manifest but no signature file was found");
            } else {
                result.notes.add(
                        "Manifest is unsigned; integrity only (no authenticity). Use protect --sign-key to sign.");
            }
            return;
        }
        result.signaturePresent = true;
        if (manifest == null || manifestBytes == null) {
            result.signatureOk = Boolean.FALSE;
            if (trustedHex != null) {
                result.signatureTrusted = Boolean.FALSE;
            }
            addIssue(result, "signature_invalid", SIGNATURE_FILE,
                    "cannot verify signature without a valid manifest");
            return;
        }
        byte[] sigBytesRaw;
        try {
            sigBytesRaw = readRegularBounded(sigPath, MAX_SIGNATURE_BYTES, "signature");
        } catch (IOException e) {
            failSignature(result, trustedHex, e.getMessage());
            return;
        }
        Object parsed;
        try {
            parsed = JsonParser.parse(sigBytesRaw);
        } catch (JsonException e) {
            failSignature(result, trustedHex, "parse signature: " + e.getMessage());
            return;
        }
        if (!(parsed instanceof Map<?, ?> rawEnv)) {
            failSignature(result, trustedHex, "signature envelope must be a JSON object");
            return;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> env = (Map<String, Object>) rawEnv;
        Object sv = env.get("schema_version");
        if (!(sv instanceof String)) {
            failSignature(result, trustedHex, "signature envelope has no schema_version");
            return;
        }
        Object alg = env.get("algorithm");
        if (!(alg instanceof String algStr) || !algStr.equals("ed25519")) {
            failSignature(result, trustedHex, "unsupported signature algorithm");
            return;
        }
        Object pk = env.get("public_key");
        if (!(pk instanceof String pkStr) || !isHexOfLength(pkStr, 64)) {
            failSignature(result, trustedHex, "bad public key hex");
            return;
        }
        Object sig = env.get("signature");
        if (!(sig instanceof String sigStr) || !isHexOfLength(sigStr, 128)) {
            failSignature(result, trustedHex, "bad signature hex");
            return;
        }
        Object msha = env.get("manifest_sha256");
        if (!(msha instanceof String mshaStr) || !isHexOfLength(mshaStr, 64)) {
            failSignature(result, trustedHex, "bad manifest_sha256 hex");
            return;
        }

        String embeddedHex = pkStr.toLowerCase(Locale.ROOT);
        byte[] canonical;
        try {
            canonical = canonicalManifestBytes(manifest);
        } catch (ArithmeticException e) {
            failSignature(result, trustedHex, "manifest total_bytes overflow");
            return;
        }
        String actualHash = sha256Hex(canonical);
        if (!actualHash.equals(mshaStr.toLowerCase(Locale.ROOT))) {
            failSignature(result, trustedHex, "manifest_sha256 in signature envelope does not match canonical manifest bytes");
            return;
        }
        if (trustedHex != null && !trustedHex.equals(embeddedHex)) {
            result.signatureTrusted = Boolean.FALSE;
            failSignature(result, trustedHex,
                    "signature was made with a different public key than the trusted key");
            return;
        }
        try {
            byte[] spki = new byte[ED25519_SPKI_PREFIX.length + 32];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(hexToBytes(embeddedHex), 0, spki, ED25519_SPKI_PREFIX.length, 32);
            PublicKey pubKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(pubKey);
            verifier.update(canonical);
            boolean valid = verifier.verify(hexToBytes(sigStr));
            if (valid) {
                result.signatureOk = Boolean.TRUE;
                if (trustedHex != null) {
                    result.signatureTrusted = Boolean.TRUE;
                } else if (trustedKeyError == null && requireSignature) {
                    addIssue(result, "signature_untrusted", SIGNATURE_FILE,
                            "Signature is valid only against the embedded key. Pass --public-key to establish trust.");
                } else if (trustedKeyError == null) {
                    result.signatureTrusted = null;
                    result.notes.add(
                            "Signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied. Pass --public-key to establish trust.");
                }
            } else {
                result.signatureOk = Boolean.FALSE;
                result.signatureTrusted = trustedHex != null ? Boolean.FALSE : null;
                addIssue(result, "signature_invalid", SIGNATURE_FILE, "Ed25519 signature verification failed");
            }
        } catch (Exception e) {
            result.signatureOk = Boolean.FALSE;
            if (trustedHex != null) {
                result.signatureTrusted = Boolean.FALSE;
            }
            addIssue(result, "signature_invalid", SIGNATURE_FILE,
                    "bad public key or signature: " + safeMessage(e));
        }
    }

    private static void failSignature(Result result, String trustedHex, String detail) {
        result.signatureOk = Boolean.FALSE;
        if (trustedHex != null) {
            result.signatureTrusted = Boolean.FALSE;
        }
        addIssue(result, "signature_invalid", SIGNATURE_FILE, detail);
    }

    private static String reportJson(Result r) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"schema_version\": \"1.0\",\n");
        sb.append("  \"ok\": ").append(r.ok).append(",\n");
        sb.append("  \"manifest_present\": ").append(r.manifestPresent).append(",\n");
        sb.append("  \"manifest_ok\": ").append(r.manifestOk).append(",\n");
        sb.append("  \"signature_present\": ").append(r.signaturePresent).append(",\n");
        sb.append("  \"signature_ok\": ").append(r.signatureOk == null ? "null" : r.signatureOk).append(",\n");
        sb.append("  \"signature_trusted\": ")
                .append(r.signatureTrusted == null ? "null" : r.signatureTrusted).append(",\n");
        sb.append("  \"files_expected\": ").append(r.filesExpected).append(",\n");
        sb.append("  \"files_verified\": ").append(r.filesVerified).append(",\n");
        sb.append("  \"files_missing\": ").append(r.filesMissing).append(",\n");
        sb.append("  \"files_modified\": ").append(r.filesModified).append(",\n");
        sb.append("  \"files_unexpected\": ").append(r.filesUnexpected).append(",\n");
        sb.append("  \"issues\": [");
        for (int i = 0; i < r.issues.size(); i++) {
            Issue issue = r.issues.get(i);
            sb.append(i == 0 ? "\n" : ",\n");
            sb.append("    {\n");
            sb.append("      \"kind\": ");
            appendJsonString(sb, issue.kind);
            sb.append(",\n      \"path\": ");
            appendJsonString(sb, issue.path);
            sb.append(",\n      \"detail\": ");
            appendJsonString(sb, issue.detail);
            sb.append("\n    }");
        }
        sb.append(r.issues.isEmpty() ? "],\n" : "\n  ],\n");
        sb.append("  \"notes\": [");
        for (int i = 0; i < r.notes.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append("\n    ");
            appendJsonString(sb, r.notes.get(i));
        }
        sb.append(r.notes.isEmpty() ? "]\n" : "\n  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String signatureLabel(Result r) {
        if (!r.signaturePresent) {
            return "unsigned";
        }
        if (Boolean.TRUE.equals(r.signatureOk)) {
            if (Boolean.TRUE.equals(r.signatureTrusted)) {
                return "valid+trusted";
            }
            return "valid (untrusted key)";
        }
        return "invalid";
    }

    private static void printUsage(java.io.PrintStream out) {
        out.print(USAGE);
    }

    public static void main(String[] args) {
        String dirArg = null;
        Path manifestOverride = null;
        Path signatureOverride = null;
        String publicKeySpec = null;
        boolean publicKeyMustBeHex = false;
        boolean requireSignature = false;
        boolean json = false;
        boolean help = false;

        try {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "-h":
                    case "--help":
                        help = true;
                        break;
                    case "--manifest":
                        if (i + 1 >= args.length) {
                            throw new IllegalArgumentException("missing value for " + arg);
                        }
                        manifestOverride = Paths.get(args[++i]);
                        break;
                    case "--signature":
                        if (i + 1 >= args.length) {
                            throw new IllegalArgumentException("missing value for " + arg);
                        }
                        signatureOverride = Paths.get(args[++i]);
                        break;
                    case "--public-key":
                        if (i + 1 >= args.length) {
                            throw new IllegalArgumentException("missing value for " + arg);
                        }
                        publicKeySpec = args[++i];
                        publicKeyMustBeHex = false;
                        break;
                    case "--public-key-hex":
                        if (i + 1 >= args.length) {
                            throw new IllegalArgumentException("missing value for " + arg);
                        }
                        publicKeySpec = args[++i];
                        publicKeyMustBeHex = true;
                        break;
                    case "--require-signature":
                        requireSignature = true;
                        break;
                    case "--json":
                        json = true;
                        break;
                    default:
                        if (arg.startsWith("-")) {
                            throw new IllegalArgumentException("unknown option: " + arg);
                        }
                        if (dirArg != null) {
                            throw new IllegalArgumentException("unexpected argument: " + arg);
                        }
                        dirArg = arg;
                        break;
                }
            }
        } catch (IllegalArgumentException e) {
            System.err.println("error: " + e.getMessage());
            System.err.println();
            printUsage(System.err);
            System.exit(2);
            return;
        }
        if (help) {
            printUsage(System.out);
            System.exit(0);
            return;
        }
        if (dirArg == null) {
            System.err.println("error: missing <artifact-dir>");
            System.err.println();
            printUsage(System.err);
            System.exit(2);
            return;
        }
        if (publicKeyMustBeHex && publicKeySpec != null) {
            String trimmed = publicKeySpec.trim();
            if (!isHexOfLength(trimmed, 64)) {
                System.err.println("error: --public-key-hex must be 64 hex characters (32 bytes)");
                System.exit(2);
                return;
            }
            publicKeySpec = trimmed;
        }
        Result result;
        try {
            result = verifyArtifact(Paths.get(dirArg), manifestOverride, signatureOverride, publicKeySpec,
                    requireSignature);
        } catch (Exception e) {
            System.err.println("error: " + safeMessage(e));
            System.exit(2);
            return;
        }
        if (json) {
            System.out.print(reportJson(result));
        } else {
            String status = result.ok ? "OK" : "FAILED";
            System.out.println("verify '" + dirArg + "': " + status + " (expected " + result.filesExpected
                    + ", verified " + result.filesVerified + ", missing " + result.filesMissing
                    + ", modified " + result.filesModified + ", unexpected " + result.filesUnexpected
                    + ", signature: " + signatureLabel(result) + ")");
            for (Issue issue : result.issues) {
                System.out.println("  [" + issue.kind + "] " + issue.path + ": " + issue.detail);
            }
            for (String note : result.notes) {
                System.out.println("  note: " + note);
            }
        }
        System.exit(result.ok ? 0 : 1);
    }
}
