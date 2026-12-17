// End-to-end self-test for NreaManifestVerifier using the real nrea CLI to build
// throwaway signed fixtures in a temporary directory.
//
// Usage: java -cp <classes> NreaVerifierSelfTest <path-to-nrea-binary>
//   or set NREA_BIN.
//
// Exit codes: 0 all tests passed, 1 a test failed, 2 harness/setup error.

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

public final class NreaVerifierSelfTest {
    private static Path nreaBin;
    private static Path tmpRoot;
    private static Path fixtureDir;
    private static String publicKeyHex;
    private static Path publicKeyFile;
    private static String otherPublicKeyHex;
    private static int passed = 0;

    private NreaVerifierSelfTest() {
    }

    private record RunResult(int exitCode, String stdout, String stderr) {
    }

    public static void main(String[] args) {
        String bin = args.length > 0 ? args[0] : System.getenv("NREA_BIN");
        if (bin == null || bin.isBlank()) {
            System.err.println("ERROR: nrea binary path argument or NREA_BIN is required");
            System.exit(2);
            return;
        }
        nreaBin = Paths.get(bin);
        if (!Files.isRegularFile(nreaBin)) {
            System.err.println("ERROR: nrea binary not found: " + nreaBin);
            System.exit(2);
            return;
        }
        int exitCode = 0;
        try {
            tmpRoot = Files.createTempDirectory("nrea-java-verify-");
            setup();
            runAll();
            System.out.println("SUMMARY: " + passed + " passed, 0 failed");
        } catch (Throwable t) {
            System.err.println("FAIL: " + t.getClass().getSimpleName() + ": " + t.getMessage());
            exitCode = 1;
        } finally {
            if (tmpRoot != null) {
                deleteTree(tmpRoot);
            }
        }
        System.exit(exitCode);
    }

    private static void setup() throws Exception {
        Path src = tmpRoot.resolve("src");
        Files.createDirectories(src.resolve("nested"));
        Files.writeString(src.resolve("app.txt"), "hello nrea\n", StandardCharsets.UTF_8);
        Files.writeString(src.resolve("a-z.txt"), "z\n", StandardCharsets.UTF_8);
        Files.writeString(src.resolve("a-\u00e9.txt"), "e\n", StandardCharsets.UTF_8);
        Files.writeString(src.resolve("unicode-\u00e9.txt"), "unicode\n", StandardCharsets.UTF_8);
        Files.write(src.resolve("nested").resolve("data.bin"), new byte[] {0, 1, 2, 3, (byte) 250, (byte) 251});

        Path keyFile = tmpRoot.resolve("signing-key.json");
        publicKeyFile = tmpRoot.resolve("public-key.json");
        runNrea("keygen", "--out", keyFile.toString(), "--public-out", publicKeyFile.toString());
        publicKeyHex = readPublicKey(publicKeyFile);

        Path otherKeyFile = tmpRoot.resolve("other-key.json");
        Path otherPublicFile = tmpRoot.resolve("other-public-key.json");
        runNrea("keygen", "--out", otherKeyFile.toString(), "--public-out", otherPublicFile.toString());
        otherPublicKeyHex = readPublicKey(otherPublicFile);

        fixtureDir = tmpRoot.resolve("artifact");
        runNrea("protect", src.toString(), "--output", fixtureDir.toString(), "--sign-key", keyFile.toString());
    }

    private static String readPublicKey(Path path) throws IOException {
        Object parsed = NreaManifestVerifierJson.parse(Files.readAllBytes(path));
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) parsed;
        Object pk = obj.get("public_key");
        if (!(pk instanceof String s) || s.length() != 64) {
            throw new IllegalStateException("unexpected public key file shape");
        }
        return s;
    }

    // Tiny reflection-free JSON reader for test fixtures only; reuses the verifier's parser indirectly
    // by reading the public_key with a regex-free scan is unnecessary, so use the verifier's key loader
    // plus a minimal extraction.
    private static final class NreaManifestVerifierJson {
        static Object parse(byte[] bytes) throws IOException {
            // The verifier's parser is private; extract public_key via loadPublicKeyHex round-trip is not
            // possible without the value, so parse the single field with a small strict scan.
            String text = new String(bytes, StandardCharsets.UTF_8);
            int idx = text.indexOf("\"public_key\"");
            if (idx < 0) {
                throw new IOException("no public_key in key file");
            }
            int colon = text.indexOf(':', idx);
            int start = text.indexOf('"', colon + 1);
            int end = text.indexOf('"', start + 1);
            String hex = text.substring(start + 1, end);
            if (!hex.matches("[0-9a-fA-F]{64}")) {
                throw new IOException("bad public key hex in key file");
            }
            java.util.Map<String, Object> map = new java.util.HashMap<>();
            map.put("public_key", hex);
            return map;
        }
    }

    private static void runNrea(String... args) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(nreaBin.toString());
        cmd.addAll(List.of(args));
        RunResult res = runProcess(cmd);
        if (res.exitCode() != 0) {
            throw new IllegalStateException("nrea " + args[0] + " failed with exit " + res.exitCode()
                    + ": " + res.stderr().trim());
        }
    }

    private static RunResult runProcess(List<String> cmd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(false);
        Process p = pb.start();
        byte[] out = readAll(p.getInputStream());
        byte[] err = readAll(p.getErrorStream());
        int code = p.waitFor();
        return new RunResult(code, new String(out, StandardCharsets.UTF_8), new String(err, StandardCharsets.UTF_8));
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    private static Path copyFixture(String name) throws IOException {
        Path dest = tmpRoot.resolve(name);
        try (Stream<Path> stream = Files.walk(fixtureDir)) {
            for (Path src : (Iterable<Path>) stream::iterator) {
                Path rel = fixtureDir.relativize(src);
                Path target = dest.resolve(rel.toString());
                if (Files.isDirectory(src)) {
                    Files.createDirectories(target);
                } else {
                    Files.createDirectories(target.getParent());
                    Files.copy(src, target);
                }
            }
        }
        return dest;
    }

    private static void deleteTree(Path root) {
        try (Stream<Path> stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best effort cleanup
                }
            });
        } catch (IOException ignored) {
            // best effort cleanup
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void pass(String name) {
        passed++;
        System.out.println("PASS: " + name);
    }

    private static void runAll() throws Exception {
        // 1. Valid signed artifact with trusted key (hex and JSON key file).
        NreaManifestVerifier.Result ok = NreaManifestVerifier.verifyArtifact(fixtureDir, publicKeyHex, true);
        check(ok.ok, "valid artifact should pass");
        check(ok.manifestPresent && ok.manifestOk, "manifest present/ok");
        check(ok.signaturePresent, "signature present");
        check(Boolean.TRUE.equals(ok.signatureOk), "signature_ok true");
        check(Boolean.TRUE.equals(ok.signatureTrusted), "signature_trusted true");
        check(ok.filesExpected == 5, "expected 5 files, got " + ok.filesExpected);
        check(ok.filesVerified == 5, "verified 5 files, got " + ok.filesVerified);
        check(ok.filesMissing == 0 && ok.filesModified == 0 && ok.filesUnexpected == 0, "no file issues");
        check(ok.issues.isEmpty(), "no issues: " + ok.issues);
        pass("valid signed artifact (unicode paths) verifies and is trusted with key hex");

        NreaManifestVerifier.Result viaFile = NreaManifestVerifier.verifyArtifact(
                fixtureDir, publicKeyFile.toString(), true);
        check(viaFile.ok && Boolean.TRUE.equals(viaFile.signatureTrusted), "valid via JSON key file");
        pass("valid signed artifact verifies with JSON public key file");

        // 2. Valid signature without trusted key is cryptographically ok but untrusted.
        NreaManifestVerifier.Result untrusted = NreaManifestVerifier.verifyArtifact(fixtureDir, null, false);
        check(untrusted.ok, "untrusted valid signature should still pass integrity");
        check(Boolean.TRUE.equals(untrusted.signatureOk), "signature_ok true");
        check(untrusted.signatureTrusted == null, "signature_trusted null");
        check(untrusted.notes.stream().anyMatch(n -> n.contains("no trusted")), "untrusted note");
        pass("valid signature without trusted key is cryptographically ok but untrusted");

        NreaManifestVerifier.Result required = NreaManifestVerifier.verifyArtifact(fixtureDir, null, true);
        check(!required.ok && Boolean.TRUE.equals(required.signatureOk), "valid but untrusted signature");
        check(required.signatureTrusted == null, "missing trust pin");
        check(hasIssue(required, "signature_untrusted", "nrea-manifest.sig.json"), "untrusted issue");
        pass("mandatory signature requires a trusted publisher");

        // 3. Modified file.
        Path modDir = copyFixture("modified");
        Files.writeString(modDir.resolve("app.txt"), "tampered nrea\n", StandardCharsets.UTF_8);
        NreaManifestVerifier.Result mod = NreaManifestVerifier.verifyArtifact(modDir, publicKeyHex, true);
        check(!mod.ok, "modified should fail");
        check(mod.filesModified == 1 && mod.filesVerified == 4, "modified counters");
        check(hasIssue(mod, "modified", "app.txt"), "modified issue");
        pass("modified file is detected");

        // 4. Missing file.
        Path missDir = copyFixture("missing");
        Files.delete(missDir.resolve("nested").resolve("data.bin"));
        NreaManifestVerifier.Result miss = NreaManifestVerifier.verifyArtifact(missDir, publicKeyHex, true);
        check(!miss.ok, "missing should fail");
        check(miss.filesMissing == 1 && miss.filesVerified == 4, "missing counters");
        check(hasIssue(miss, "missing", "nested/data.bin"), "missing issue");
        pass("missing file is detected");

        // 5. Unexpected file; root nrea-* metadata ignored.
        Path extraDir = copyFixture("unexpected");
        Files.writeString(extraDir.resolve("extra.dll"), "not listed", StandardCharsets.UTF_8);
        Files.writeString(extraDir.resolve("nrea-extra-metadata.json"), "{}", StandardCharsets.UTF_8);
        NreaManifestVerifier.Result extra = NreaManifestVerifier.verifyArtifact(extraDir, publicKeyHex, true);
        check(!extra.ok, "unexpected should fail");
        check(extra.filesUnexpected == 1, "unexpected count");
        check(hasIssue(extra, "unexpected", "extra.dll"), "unexpected issue");
        check(extra.issues.stream().noneMatch(i -> i.path.startsWith("nrea-")), "nrea-* metadata ignored");
        pass("unexpected file detected; root nrea-* metadata ignored");

        // 6. Wrong trusted key.
        NreaManifestVerifier.Result wrongKey = NreaManifestVerifier.verifyArtifact(
                fixtureDir, otherPublicKeyHex, true);
        check(!wrongKey.ok, "wrong key should fail");
        check(Boolean.FALSE.equals(wrongKey.signatureTrusted), "signature_trusted false");
        check(wrongKey.issues.stream().anyMatch(i -> i.kind.equals("signature_invalid")), "signature_invalid issue");
        pass("wrong trusted key fails");

        // 7. Tampered signature.
        Path sigDir = copyFixture("tampered-sig");
        Path sigPath = sigDir.resolve("nrea-manifest.sig.json");
        String sigText = Files.readString(sigPath, StandardCharsets.UTF_8);
        int sigIdx = sigText.indexOf("\"signature\"");
        int colon = sigText.indexOf(':', sigIdx);
        int q1 = sigText.indexOf('"', colon);
        char first = sigText.charAt(q1 + 1);
        String flipped = (first == '0' ? "1" : "0") + sigText.substring(q1 + 2);
        Files.writeString(sigPath, sigText.substring(0, q1 + 1) + flipped, StandardCharsets.UTF_8);
        NreaManifestVerifier.Result badSig = NreaManifestVerifier.verifyArtifact(sigDir, publicKeyHex, true);
        check(!badSig.ok, "tampered sig should fail");
        check(Boolean.FALSE.equals(badSig.signatureOk), "signature_ok false");
        check(badSig.issues.stream().anyMatch(i -> i.kind.equals("signature_invalid")), "signature_invalid issue");
        pass("tampered signature fails");

        // 8. Canonicalization: reformatted manifest still verifies (matches nrea verify canonical semantics).
        Path canonDir = copyFixture("reformatted-manifest");
        Path canonManifest = canonDir.resolve("nrea-manifest.json");
        String raw = Files.readString(canonManifest, StandardCharsets.UTF_8);
        // Re-serialize compactly with same semantic content (different raw bytes).
        String compact = raw.replace("\n", "").replace("  ", "");
        check(!compact.equals(raw), "compact form differs");
        Files.writeString(canonManifest, compact, StandardCharsets.UTF_8);
        NreaManifestVerifier.Result canon = NreaManifestVerifier.verifyArtifact(canonDir, publicKeyHex, true);
        check(canon.ok && Boolean.TRUE.equals(canon.signatureTrusted),
                "reformatted manifest should still verify over canonical bytes: " + canon.issues);
        RunResult nreaCanon = runProcess(List.of(nreaBin.toString(), "verify", canonDir.toString(),
                "--public-key", publicKeyFile.toString(), "--require-signature"));
        check(nreaCanon.exitCode() == 0, "nrea verify should also accept reformatted manifest: " + nreaCanon.stdout());
        pass("canonical manifest bytes match nrea signing (reformatted manifest verifies)");

        // 8b. Semantically altered manifest breaks signature.
        Path alteredDir = copyFixture("altered-manifest");
        Path alteredManifest = alteredDir.resolve("nrea-manifest.json");
        String altered = Files.readString(alteredManifest, StandardCharsets.UTF_8)
                .replace("\"path\": \"app.txt\"", "\"path\": \"other.txt\"");
        Files.writeString(alteredManifest, altered, StandardCharsets.UTF_8);
        NreaManifestVerifier.Result alteredRes = NreaManifestVerifier.verifyArtifact(
                alteredDir, publicKeyHex, true);
        check(!alteredRes.ok && alteredRes.manifestOk, "altered manifest must pass syntax but fail verification");
        check(Boolean.FALSE.equals(alteredRes.signatureOk), "altered manifest signature_ok false");
        pass("semantically altered manifest fails signature verification");

        // 9. Unsigned artifact.
        Path unsignedDir = copyFixture("unsigned");
        Files.delete(unsignedDir.resolve("nrea-manifest.sig.json"));
        NreaManifestVerifier.Result req = NreaManifestVerifier.verifyArtifact(unsignedDir, null, true);
        check(!req.ok, "unsigned with require-signature fails");
        check(!req.signaturePresent, "signature_present false");
        check(req.issues.stream().anyMatch(i -> i.kind.equals("unsigned")), "unsigned issue");
        NreaManifestVerifier.Result opt = NreaManifestVerifier.verifyArtifact(unsignedDir, null, false);
        check(opt.ok, "unsigned optional passes integrity");
        check(opt.signaturePresent == false && opt.signatureOk == null, "unsigned fields");
        pass("unsigned artifact fails with require-signature and passes without");

        // 10. Path traversal and other unsafe manifest entries.
        for (String badPath : new String[] {"../outside.txt", "/abs.txt", "C:/win.txt", "a\\\\b.txt", "a/../b.txt", "a\u0085b.txt"}) {
            Path travDir = copyFixture("traversal-" + Math.abs(badPath.hashCode()));
            Path travManifest = travDir.resolve("nrea-manifest.json");
            String text = Files.readString(travManifest, StandardCharsets.UTF_8);
            java.util.regex.Matcher fc = java.util.regex.Pattern
                    .compile("\"file_count\":\\s*(\\d+)").matcher(text);
            java.util.regex.Matcher tb = java.util.regex.Pattern
                    .compile("\"total_bytes\":\\s*(\\d+)").matcher(text);
            check(fc.find() && tb.find(), "fixture counts present");
            long newCount = Long.parseLong(fc.group(1)) + 1;
            long newTotal = Long.parseLong(tb.group(1)) + 1;
            text = text.replaceFirst("\"file_count\":\\s*\\d+", "\"file_count\": " + newCount);
            text = text.replaceFirst("\"total_bytes\":\\s*\\d+", "\"total_bytes\": " + newTotal);
            int idx = text.indexOf("\"files\": [");
            String injected = "{\n      \"path\": \"" + badPath.replace("\\", "\\\\")
                    + "\",\n      \"size\": 1,\n      \"sha256\": \"" + "0".repeat(64) + "\"\n    },";
            text = text.substring(0, idx + "\"files\": [".length()) + "\n    " + injected
                    + text.substring(idx + "\"files\": [".length());
            Files.writeString(travManifest, text, StandardCharsets.UTF_8);
            NreaManifestVerifier.Result trav = NreaManifestVerifier.verifyArtifact(travDir, null, false);
            check(!trav.ok && !trav.manifestOk, "unsafe path should fail manifest: " + badPath);
            check(trav.issues.stream().anyMatch(i -> i.kind.equals("manifest_invalid")
                    && i.detail.contains("unsafe or invalid path")), "manifest_invalid path issue");
        }
        check(!NreaManifestVerifier.isSafeManifestPath("a\u0085b.txt"), "C1 control path must be rejected");
        pass("path traversal and unsafe manifest paths are rejected");

        // 11. Malformed signature / manifest / wrong envelope fields.
        Path malSigDir = copyFixture("malformed-sig");
        Files.writeString(malSigDir.resolve("nrea-manifest.sig.json"), "{not json", StandardCharsets.UTF_8);
        NreaManifestVerifier.Result malSig = NreaManifestVerifier.verifyArtifact(malSigDir, publicKeyHex, true);
        check(!malSig.ok && Boolean.FALSE.equals(malSig.signatureOk), "malformed sig fails");
        pass("malformed signature JSON fails");

        Path malManifestDir = copyFixture("malformed-manifest");
        Files.writeString(malManifestDir.resolve("nrea-manifest.json"), "{not json", StandardCharsets.UTF_8);
        NreaManifestVerifier.Result malMan = NreaManifestVerifier.verifyArtifact(malManifestDir, null, false);
        check(!malMan.ok && !malMan.manifestOk, "malformed manifest fails");
        check(malMan.issues.stream().anyMatch(i -> i.kind.equals("manifest_invalid")), "manifest_invalid issue");
        pass("malformed manifest JSON fails");

        Path mismatchCountDir = copyFixture("mismatched-file-count");
        Path mismatchCountManifest = mismatchCountDir.resolve("nrea-manifest.json");
        String countText = Files.readString(mismatchCountManifest, StandardCharsets.UTF_8);
        String countMutated = countText.replaceFirst("\"file_count\":\\s*\\d+", "\"file_count\": 4");
        check(!countMutated.equals(countText), "file_count mutation must change manifest");
        Files.writeString(mismatchCountManifest, countMutated, StandardCharsets.UTF_8);
        NreaManifestVerifier.Result badCount = NreaManifestVerifier.verifyArtifact(mismatchCountDir, null, false);
        check(!badCount.ok && !badCount.manifestOk, "mismatched file_count must fail manifest");
        check(badCount.issues.stream().anyMatch(i -> i.kind.equals("manifest_invalid")), "manifest_invalid issue");

        Path mismatchTotalDir = copyFixture("mismatched-total-bytes");
        Path mismatchTotalManifest = mismatchTotalDir.resolve("nrea-manifest.json");
        String totalText = Files.readString(mismatchTotalManifest, StandardCharsets.UTF_8);
        String totalMutated = totalText.replaceFirst("\"total_bytes\":\\s*\\d+", "\"total_bytes\": 0");
        check(!totalMutated.equals(totalText), "total_bytes mutation must change manifest");
        Files.writeString(mismatchTotalManifest, totalMutated, StandardCharsets.UTF_8);
        NreaManifestVerifier.Result badTotal = NreaManifestVerifier.verifyArtifact(mismatchTotalDir, null, false);
        check(!badTotal.ok && !badTotal.manifestOk, "mismatched total_bytes must fail manifest");
        check(badTotal.issues.stream().anyMatch(i -> i.kind.equals("manifest_invalid")), "manifest_invalid issue");
        pass("mismatched manifest counts and totals are rejected");

        Path algDir = copyFixture("bad-alg-sig");
        Path algSig = algDir.resolve("nrea-manifest.sig.json");
        Files.writeString(algSig, Files.readString(algSig, StandardCharsets.UTF_8)
                .replace("\"ed25519\"", "\"rsa\""), StandardCharsets.UTF_8);
        NreaManifestVerifier.Result badAlg = NreaManifestVerifier.verifyArtifact(algDir, publicKeyHex, true);
        check(!badAlg.ok && Boolean.FALSE.equals(badAlg.signatureOk), "bad alg fails");
        pass("unsupported signature algorithm fails");

        NreaManifestVerifier.Result badKey = NreaManifestVerifier.verifyArtifact(
                fixtureDir, "not-a-key", true);
        check(!badKey.ok && Boolean.FALSE.equals(badKey.signatureTrusted), "bad key spec fails");
        pass("invalid trusted key spec fails closed");

        // 12. Detached manifest/signature overrides outside artifact root.
        Path detachedDir = copyFixture("detached-root");
        Path extManifest = tmpRoot.resolve("detached-manifest.json");
        Path extSig = tmpRoot.resolve("detached-sig.json");
        Files.move(detachedDir.resolve("nrea-manifest.json"), extManifest);
        Files.move(detachedDir.resolve("nrea-manifest.sig.json"), extSig);
        NreaManifestVerifier.Result detached = NreaManifestVerifier.verifyArtifact(
                detachedDir, extManifest, extSig, publicKeyHex, true);
        check(detached.ok && Boolean.TRUE.equals(detached.signatureTrusted), "detached override verifies");
        NreaManifestVerifier.Result embedded = NreaManifestVerifier.verifyArtifact(
                detachedDir, extManifest, extSig, null, true);
        check(!embedded.ok && Boolean.TRUE.equals(embedded.signatureOk), "detached signature without pin");
        check(embedded.signatureTrusted == null && hasIssue(embedded, "signature_untrusted",
                "nrea-manifest.sig.json"), "detached signature needs independent trust");
        NreaManifestVerifier.Result stale = NreaManifestVerifier.verifyArtifact(
                detachedDir, extManifest, extSig, otherPublicKeyHex, true);
        check(!stale.ok && Boolean.FALSE.equals(stale.signatureTrusted), "detached signature with stale pin");
        check(hasIssue(stale, "signature_invalid", "nrea-manifest.sig.json"), "detached key mismatch");
        pass("--manifest/--signature detached overrides enforce publisher trust");

        // 13. CLI exit codes and JSON output.
        String javaBin = Paths.get(System.getProperty("java.home"), "bin", "java").toString();
        String cp = System.getProperty("java.class.path");
        RunResult cliOk = runProcess(List.of(javaBin, "-cp", cp, "NreaManifestVerifier",
                fixtureDir.toString(), "--public-key-hex", publicKeyHex, "--require-signature", "--json"));
        check(cliOk.exitCode() == 0, "CLI valid exit 0, got " + cliOk.exitCode() + ": " + cliOk.stderr());
        check(cliOk.stdout().contains("\"ok\": true"), "CLI JSON ok true");
        check(cliOk.stdout().contains("\"signature_trusted\": true"), "CLI JSON trusted true");

        RunResult cliUntrusted = runProcess(List.of(javaBin, "-cp", cp, "NreaManifestVerifier",
                fixtureDir.toString(), "--require-signature", "--json"));
        check(cliUntrusted.exitCode() == 1, "CLI untrusted exit 1");
        check(cliUntrusted.stdout().contains("\"signature_untrusted\""), "CLI untrusted issue");
        check(cliUntrusted.stdout().contains("--public-key"), "CLI public key hint");

        Path cliBadDir = copyFixture("cli-bad");
        Files.writeString(cliBadDir.resolve("app.txt"), "changed", StandardCharsets.UTF_8);
        RunResult cliBad = runProcess(List.of(javaBin, "-cp", cp, "NreaManifestVerifier",
                cliBadDir.toString(), "--json"));
        check(cliBad.exitCode() == 1, "CLI tampered exit 1, got " + cliBad.exitCode());
        check(cliBad.stdout().contains("\"ok\": false"), "CLI JSON ok false");

        RunResult cliUsage = runProcess(List.of(javaBin, "-cp", cp, "NreaManifestVerifier", "--bogus"));
        check(cliUsage.exitCode() == 2, "CLI usage exit 2, got " + cliUsage.exitCode());

        RunResult cliMissingDir = runProcess(List.of(javaBin, "-cp", cp, "NreaManifestVerifier",
                tmpRoot.resolve("does-not-exist").toString()));
        check(cliMissingDir.exitCode() == 2, "CLI missing dir exit 2, got " + cliMissingDir.exitCode());
        pass("CLI exit codes 0/1/2 and JSON report");

        // 14. Source launcher works (java NreaManifestVerifier.java) if source path is available.
        String sourcePath = System.getProperty("nrea.verifier.source", "");
        if (!sourcePath.isEmpty() && Files.isRegularFile(Paths.get(sourcePath))) {
            RunResult sourceRun = runProcess(List.of(javaBin, sourcePath, fixtureDir.toString(),
                    "--public-key", publicKeyFile.toString(), "--require-signature"));
            check(sourceRun.exitCode() == 0, "source launcher exit 0, got " + sourceRun.exitCode()
                    + ": " + sourceRun.stderr());
            pass("java NreaManifestVerifier.java single-file source launch works");
        }
    }

    private static boolean hasIssue(NreaManifestVerifier.Result result, String kind, String path) {
        return result.issues.stream().anyMatch(i -> i.kind.equals(kind) && i.path.equals(path));
    }
}
