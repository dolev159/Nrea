// End-to-end self-test for Nrea.Verifier.NreaVerifier using the real nrea CLI to
// build throwaway signed fixtures in a temporary directory.
//
// Usage: dotnet run --project integrations/dotnet/NreaVerifierSelfTest -c Release -- <path-to-nrea-binary>
//   or set NREA_BIN.
//
// Exit codes: 0 all tests passed, 1 a test failed, 2 harness/setup error.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Nrea.Verifier;

namespace NreaVerifierSelfTest
{
    internal static class Program
    {
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);
        private static readonly JsonSerializerOptions IndentedJson = new JsonSerializerOptions { WriteIndented = true };

        private static string _nreaBin = "";
        private static string _tmpRoot = "";
        private static string _fixtureDir = "";
        private static string _publicKeyFile = "";
        private static string _publicKeyHex = "";
        private static string _otherPublicKeyHex = "";
        private static int _passed;
        private static int _skipped;

        private sealed class SkipTestException : Exception
        {
            public SkipTestException(string message) : base(message)
            {
            }
        }

        private static int Main(string[] args)
        {
            string bin = args.Length > 0 ? args[0] : (Environment.GetEnvironmentVariable("NREA_BIN") ?? "");
            if (string.IsNullOrWhiteSpace(bin))
            {
                Console.Error.WriteLine("ERROR: nrea binary path argument or NREA_BIN is required");
                return 2;
            }
            if (!File.Exists(bin))
            {
                Console.Error.WriteLine("ERROR: nrea binary not found: " + bin);
                return 2;
            }
            _nreaBin = Path.GetFullPath(bin);
            try
            {
                _tmpRoot = Path.Combine(Path.GetTempPath(), "nrea-dotnet-selftest-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(_tmpRoot);
                Setup();
                RunAll();
                string summary = "SUMMARY: " + _passed + " passed, 0 failed";
                if (_skipped > 0)
                    summary += ", " + _skipped + " skipped";
                Console.WriteLine(summary);
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("FAIL: " + ex.GetType().Name + ": " + ex.Message);
                return 1;
            }
            finally
            {
                try
                {
                    if (Directory.Exists(_tmpRoot))
                        Directory.Delete(_tmpRoot, true);
                }
                catch
                {
                    // best-effort cleanup of throwaway fixtures
                }
            }
        }

        private static void Setup()
        {
            string src = Path.Combine(_tmpRoot, "src");
            Directory.CreateDirectory(Path.Combine(src, "nested"));
            File.WriteAllText(Path.Combine(src, "app.txt"), "hello nrea\n", Utf8NoBom);
            File.WriteAllText(Path.Combine(src, "a-z.txt"), "z\n", Utf8NoBom);
            File.WriteAllText(Path.Combine(src, "a-\u00e9.txt"), "e\n", Utf8NoBom);
            File.WriteAllText(Path.Combine(src, "unicode-\u00e9.txt"), "unicode\n", Utf8NoBom);
            // UTF-8 byte order and UTF-16 ordinal order disagree for U+E000 vs U+1F600.
            File.WriteAllText(Path.Combine(src, "z-\uE000.txt"), "private use\n", Utf8NoBom);
            File.WriteAllText(Path.Combine(src, "z-\U0001F600.txt"), "emoji\n", Utf8NoBom);
            File.WriteAllBytes(Path.Combine(src, "nested", "data.bin"), new byte[] { 0, 1, 2, 3, 250, 251 });

            string keyFile = Path.Combine(_tmpRoot, "signing-key.json");
            _publicKeyFile = Path.Combine(_tmpRoot, "public-key.json");
            RunNrea("keygen", "--out", keyFile, "--public-out", _publicKeyFile);
            _publicKeyHex = ReadPublicKeyHex(_publicKeyFile);

            string otherKeyFile = Path.Combine(_tmpRoot, "other-key.json");
            string otherPublicFile = Path.Combine(_tmpRoot, "other-public-key.json");
            RunNrea("keygen", "--out", otherKeyFile, "--public-out", otherPublicFile);
            _otherPublicKeyHex = ReadPublicKeyHex(otherPublicFile);

            _fixtureDir = Path.Combine(_tmpRoot, "artifact");
            RunNrea("protect", src, "--output", _fixtureDir, "--sign-key", keyFile);
        }

        private static void RunAll()
        {
            var tests = new (string Name, Action Test)[]
            {
                ("RFC 8032 Ed25519 test vector verifies with the test verifier", TestEd25519Vector),
                ("valid signed artifact verifies and is trusted", TestValidSignedArtifact),
                ("valid signature without trusted key is cryptographically ok but untrusted", TestValidSignatureWithoutTrustedKey),
                ("mandatory signatures require verified publisher trust", TestRequiredPublisher),
                ("trusted key without callback fails closed", TestTrustedKeyWithoutCallbackFailsClosed),
                ("reformatted and reordered manifest verifies over canonical bytes", TestReformattedManifest),
                ("canonical field tampering fails signature verification", TestTamperedCanonicalField),
                ("wrong trusted key fails with signature_trusted false", TestWrongTrustedKey),
                ("tampered signature fails", TestTamperedSignature),
                ("malformed signature envelope fails closed", TestMalformedSignatureEnvelope),
                ("manifest path traversal and unsafe paths are rejected", TestPathTraversalRejected),
                ("modified file is detected", TestModifiedFile),
                ("missing file is detected", TestMissingFile),
                ("unexpected file is detected, root nrea-* metadata is ignored", TestUnexpectedFile),
                ("invalid manifest fields and malformed JSON are rejected", TestInvalidManifestFields),
                ("unsigned artifact fails with requireSignature and passes without it", TestUnsignedArtifact),
                ("oversized manifest and signature are rejected before parsing", TestOversizedManifestAndSignature),
                ("linked/reparse directories and entries are skipped and linked roots are rejected", TestLinkedDirectorySkipped),
                ("symlinked manifest, signature and artifact files are not followed", TestSymlinkedFilesNotFollowed),
                ("issue detail path redaction covers drive/UNC/POSIX paths", TestSafeExceptionMessageRedactsPaths),
                ("unreadable unexpected file fails closed", TestUnreadableUnexpectedFileFailsClosed),
                ("unreadable subdirectory fails closed", TestUnreadableSubdirectoryFailsClosed),
                ("bounded walk rejects excessive depth and file counts", TestBoundedWalk),
                ("recorded issues are capped", TestIssueCap)
            };
            foreach (var test in tests)
            {
                try
                {
                    test.Test();
                    _passed++;
                    Console.WriteLine("PASS: " + test.Name);
                }
                catch (SkipTestException ex)
                {
                    _skipped++;
                    Console.WriteLine("SKIP: " + test.Name + " (" + ex.Message + ")");
                }
            }
        }

        private static void TestEd25519Vector()
        {
            byte[] publicKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            byte[] signature = Convert.FromHexString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
            Check(TestEd25519.Verify(publicKey, Array.Empty<byte>(), signature), "RFC 8032 test vector 1 must verify");
            byte[] tampered = (byte[])signature.Clone();
            tampered[0] ^= 1;
            Check(!TestEd25519.Verify(publicKey, Array.Empty<byte>(), tampered), "tampered signature must fail");
        }

        private static void TestValidSignedArtifact()
        {
            byte[]? seenKey = null;
            byte[]? seenMessage = null;
            byte[]? seenSignature = null;
            var result = NreaVerifier.VerifyManifest(_fixtureDir, _publicKeyHex, true, (publicKey, message, signature) =>
            {
                seenKey = publicKey;
                seenMessage = message;
                seenSignature = signature;
                return TestEd25519.Verify(publicKey, message, signature);
            });
            Check(result.Ok, "expected valid artifact to pass: " + FirstIssue(result));
            Check(result.ManifestPresent && result.ManifestOk, "manifest must be present and valid");
            Check(result.SignaturePresent && result.SignatureVerified == true && result.SignatureTrusted == true, "signature must be verified and trusted");
            Check(result.FilesExpected == 7 && result.FilesVerified == 7, "expected 7 verified files, got " + result.FilesExpected + "/" + result.FilesVerified);
            Check(result.Issues.Count == 0, "expected no issues: " + FirstIssue(result));
            Check(seenKey != null && seenKey.Length == 32, "callback must receive 32-byte public key");
            Check(seenSignature != null && seenSignature.Length == 64, "callback must receive 64-byte signature");

            byte[] rawManifest = File.ReadAllBytes(Path.Combine(_fixtureDir, NreaVerifier.ManifestFileName));
            Check(seenMessage != null && seenMessage.AsSpan().SequenceEqual(rawManifest), "callback must receive canonical bytes equal to real nrea manifest output");
            Check(NreaVerifier.CanonicalManifestBytes(rawManifest).AsSpan().SequenceEqual(rawManifest), "CanonicalManifestBytes must match real nrea manifest output");
        }

        private static void TestValidSignatureWithoutTrustedKey()
        {
            var result = NreaVerifier.VerifyManifest(_fixtureDir, null, false, TestEd25519.Verify);
            Check(result.Ok, "expected valid artifact to pass without trusted key: " + FirstIssue(result));
            Check(result.SignaturePresent && result.SignatureVerified == true, "signature must be cryptographically verified");
            Check(result.SignatureTrusted == null, "signature must be untrusted when no trusted key is supplied");
            Check(result.Notes.Any(n => n.Contains("no trusted", StringComparison.Ordinal)), "expected note about missing trusted key");
        }

        private static void TestRequiredPublisher()
        {
            var unverified = NreaVerifier.VerifyManifest(_fixtureDir, null, true, null);
            Check(!unverified.Ok && unverified.SignaturePresent, "presence does not verify a signature");
            Check(unverified.SignatureVerified == null && unverified.SignatureTrusted == null, "no verification or pin");
            Check(unverified.Issues.Any(issue => issue.Kind == "signature_unverifiable"), "missing verifier issue");

            var embedded = NreaVerifier.VerifyManifest(_fixtureDir, null, true, TestEd25519.Verify);
            Check(!embedded.Ok && embedded.SignatureVerified == true, "embedded key alone cannot establish trust");
            Check(embedded.SignatureTrusted == null, "absent pin is not a mismatched pin");
            Check(embedded.Issues.Any(issue => issue.Kind == "signature_untrusted" &&
                issue.Path == NreaVerifier.SignatureFileName), "missing publisher issue");

            var invalid = NreaVerifier.VerifyManifest(_fixtureDir, "invalid", true, TestEd25519.Verify);
            Check(!invalid.Ok && invalid.SignatureTrusted == false, "invalid pin is not an absent pin");
            Check(!invalid.Issues.Any(issue => issue.Kind == "signature_untrusted"), "do not mask invalid pin");
        }

        private static void TestTrustedKeyWithoutCallbackFailsClosed()
        {
            var result = NreaVerifier.VerifyManifest(_fixtureDir, _publicKeyHex, true, null);
            Check(!result.Ok, "trusted key without callback must fail closed");
            Check(result.SignatureTrusted == false, "signature_trusted must be false");
            Check(result.Issues.Any(i => i.Kind == "signature_unverifiable"), "expected signature_unverifiable issue");

            var integrityOnly = NreaVerifier.VerifyManifest(_fixtureDir, null, false, null);
            Check(integrityOnly.Ok, "integrity-only check should pass: " + FirstIssue(integrityOnly));
            Check(integrityOnly.SignatureVerified == null, "signature_verified must stay null without callback");
            Check(integrityOnly.Notes.Any(n => n.Contains("Ed25519 verification was not performed", StringComparison.Ordinal)), "expected note that Ed25519 was not checked");
        }

        private static void TestReformattedManifest()
        {
            string dir = CopyFixture("reformatted-manifest");
            string manifestPath = Path.Combine(dir, NreaVerifier.ManifestFileName);
            byte[] originalCanonical = File.ReadAllBytes(manifestPath);
            var node = ParseObject(manifestPath);
            var files = node["files"]!.AsArray();
            var reversed = new JsonArray();
            foreach (var item in files.Reverse())
            {
                reversed.Add(item!.DeepClone());
            }
            long totalBytes = 0;
            foreach (var item in files)
            {
                totalBytes += item!["size"]!.GetValue<long>();
            }
            var reformatted = new JsonObject
            {
                ["files"] = reversed,
                ["extra_unknown_field"] = new JsonObject { ["ignored"] = true },
                ["total_bytes"] = totalBytes,
                ["file_count"] = files.Count,
                ["algorithm"] = "sha256",
                ["schema_version"] = "1.0"
            };
            byte[] reformattedBytes = Utf8NoBom.GetBytes(reformatted.ToJsonString());
            File.WriteAllBytes(manifestPath, reformattedBytes);
            Check(!reformattedBytes.AsSpan().SequenceEqual(originalCanonical), "reformatted manifest bytes must differ from canonical bytes");
            Check(NreaVerifier.CanonicalManifestBytes(reformattedBytes).AsSpan().SequenceEqual(originalCanonical), "canonicalized reformatted manifest must equal original canonical bytes");

            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(result.Ok, "reformatted manifest must verify over canonical bytes: " + FirstIssue(result));
            Check(result.SignatureVerified == true && result.SignatureTrusted == true, "reformatted manifest signature must verify and be trusted");
            Check(result.FilesVerified == 7 && result.Issues.Count == 0, "reformatted manifest must still verify all files with no issues");

            // Real nrea verify agrees: counts/totals match entries and canonicalization sorts files.
            RunNrea("verify", dir, "--public-key", _publicKeyFile, "--require-signature");
        }

        private static void TestTamperedCanonicalField()
        {
            string dir = CopyFixture("tampered-manifest");
            string manifestPath = Path.Combine(dir, NreaVerifier.ManifestFileName);
            var node = ParseObject(manifestPath);
            var rec = node["files"]!.AsArray()[0]!.AsObject();
            string sha = rec["sha256"]!.GetValue<string>();
            rec["sha256"] = (sha[0] == '0' ? "1" : "0") + sha.Substring(1);
            WriteJson(manifestPath, node);

            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok, "tampered canonical field must fail");
            Check(result.SignaturePresent && result.SignatureVerified == false, "signature must fail against changed canonical bytes");
            Check(result.Issues.Any(i => i.Kind == "signature_invalid"), "expected signature_invalid issue");
            Check(result.Issues.Any(i => i.Kind == "modified"), "expected modified issue for changed sha256");
        }

        private static void TestWrongTrustedKey()
        {
            var result = NreaVerifier.VerifyManifest(_fixtureDir, _otherPublicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok, "wrong trusted key must fail");
            Check(result.SignatureTrusted == false && result.SignatureVerified == false, "wrong key must fail signature checks");
            Check(result.Issues.Any(i => i.Kind == "signature_invalid"), "expected signature_invalid issue");
        }

        private static void TestTamperedSignature()
        {
            string dir = CopyFixture("tampered-sig");
            string sigPath = Path.Combine(dir, NreaVerifier.SignatureFileName);
            var env = ParseObject(sigPath);
            string signature = env["signature"]!.GetValue<string>();
            env["signature"] = (signature[0] == '0' ? "1" : "0") + signature.Substring(1);
            WriteJson(sigPath, env);

            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok, "tampered signature must fail");
            Check(result.SignaturePresent && result.SignatureVerified == false, "tampered signature must be rejected");
            Check(result.Issues.Any(i => i.Kind == "signature_invalid" && i.Detail.Contains("Ed25519", StringComparison.Ordinal)), "expected Ed25519 signature_invalid issue");
        }

        private static void TestMalformedSignatureEnvelope()
        {
            string dir = CopyFixture("malformed-sig");
            File.WriteAllText(Path.Combine(dir, NreaVerifier.SignatureFileName), "{not json", Utf8NoBom);
            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok && result.SignatureVerified == false, "malformed signature envelope must fail closed");
            Check(result.Issues.Any(i => i.Kind == "signature_invalid"), "expected signature_invalid issue");

            string dir2 = CopyFixture("sig-missing-schema");
            string sigPath = Path.Combine(dir2, NreaVerifier.SignatureFileName);
            var env = ParseObject(sigPath);
            env.Remove("schema_version");
            WriteJson(sigPath, env);
            var result2 = NreaVerifier.VerifyManifest(dir2, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result2.Ok && result2.SignatureVerified == false, "signature envelope without schema_version must fail closed");
            Check(result2.Issues.Any(i => i.Kind == "signature_invalid"), "expected signature_invalid issue for missing schema_version");
        }

        private static void TestPathTraversalRejected()
        {
            string[] badPaths =
            {
                "../outside.txt",
                "..\\outside.txt",
                "/abs.txt",
                "C:/evil.txt",
                "nested//empty.txt",
                "nested/./x.txt",
                "nested/../x.txt",
                "CON.txt",
                "dir/trailing./x.txt",
                "dir/trailing /x.txt",
                "bad\\slash.txt"
            };
            for (int i = 0; i < badPaths.Length; i++)
            {
                string dir = CopyFixture("traversal-" + i);
                string manifestPath = Path.Combine(dir, NreaVerifier.ManifestFileName);
                var node = ParseObject(manifestPath);
                node["files"]!.AsArray().Add(new JsonObject
                {
                    ["path"] = badPaths[i],
                    ["size"] = 1,
                    ["sha256"] = new string('0', 64)
                });
                WriteJson(manifestPath, node);

                var result = NreaVerifier.VerifyManifest(dir);
                Check(!result.Ok && !result.ManifestOk, "unsafe path must be rejected: " + badPaths[i]);
                Check(result.Issues.Any(issue => issue.Kind == "manifest_invalid" && issue.Detail.Contains("unsafe", StringComparison.Ordinal)), "expected unsafe manifest_invalid issue for " + badPaths[i]);
            }
        }

        private static void TestModifiedFile()
        {
            string dir = CopyFixture("modified");
            File.WriteAllText(Path.Combine(dir, "app.txt"), "tampered nrea\n", Utf8NoBom);
            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok, "modified file must fail verification");
            Check(result.FilesModified == 1 && result.FilesVerified == 6, "expected 1 modified and 6 verified files");
            Check(result.Issues.Any(i => i.Kind == "modified" && i.Path == "app.txt"), "expected modified issue for app.txt");
            Check(result.SignatureVerified == true, "manifest signature itself is still valid");
        }

        private static void TestMissingFile()
        {
            string dir = CopyFixture("missing");
            File.Delete(Path.Combine(dir, "nested", "data.bin"));
            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok, "missing file must fail verification");
            Check(result.FilesMissing == 1 && result.FilesVerified == 6, "expected 1 missing and 6 verified files");
            Check(result.Issues.Any(i => i.Kind == "missing" && i.Path == "nested/data.bin"), "expected missing issue for nested/data.bin");
        }

        private static void TestUnexpectedFile()
        {
            string dir = CopyFixture("unexpected");
            File.WriteAllText(Path.Combine(dir, "extra.dll"), "not listed", Utf8NoBom);
            File.WriteAllText(Path.Combine(dir, "nrea-extra-metadata.json"), "{}", Utf8NoBom);
            var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!result.Ok, "unexpected file must fail verification");
            Check(result.FilesUnexpected == 1 && result.FilesVerified == 7, "expected 1 unexpected and 7 verified files");
            Check(result.Issues.Any(i => i.Kind == "unexpected" && i.Path == "extra.dll"), "expected unexpected issue for extra.dll");
            Check(!result.Issues.Any(i => i.Path.StartsWith("nrea-", StringComparison.Ordinal)), "root nrea-* metadata must be ignored");
        }

        private static void TestInvalidManifestFields()
        {
            var mutations = new (string Name, Action<JsonObject> Mutate)[]
            {
                ("missing-file-count", node => node.Remove("file_count")),
                ("missing-total-bytes", node => node.Remove("total_bytes")),
                ("string-file-count", node => node["file_count"] = "7"),
                ("negative-total-bytes", node => node["total_bytes"] = -1),
                ("mismatched-file-count", node => node["file_count"] = node["files"]!.AsArray().Count + 1),
                ("mismatched-total-bytes", node => node["total_bytes"] = node["total_bytes"]!.GetValue<long>() + 1),
                ("missing-schema-version", node => node.Remove("schema_version")),
                ("unsupported-algorithm", node => node["algorithm"] = "sha1"),
                ("invalid-entry-sha256", node => node["files"]!.AsArray()[0]!.AsObject()["sha256"] = "not-hex"),
                ("invalid-entry-size", node => node["files"]!.AsArray()[0]!.AsObject()["size"] = "abc"),
                ("c1-control-path", node => node["files"]!.AsArray()[0]!.AsObject()["path"] = "app\u0085.txt")
            };
            foreach (var mutation in mutations)
            {
                string dir = CopyFixture("invalid-" + mutation.Name);
                string manifestPath = Path.Combine(dir, NreaVerifier.ManifestFileName);
                var node = ParseObject(manifestPath);
                mutation.Mutate(node);
                WriteJson(manifestPath, node);
                var result = NreaVerifier.VerifyManifest(dir);
                Check(!result.Ok && !result.ManifestOk, mutation.Name + " must be rejected");
                Check(result.Issues.Any(i => i.Kind == "manifest_invalid"), mutation.Name + " must report manifest_invalid");
            }

            var textMutations = new (string Name, Func<string, string> Mutate)[]
            {
                ("float-file-count", text => ReplaceRequired(text, "\"file_count\": 7", "\"file_count\": 7.0")),
                ("duplicate-key", text => ReplaceRequired(text, "\"algorithm\": \"sha256\",", "\"algorithm\": \"sha256\",\n  \"algorithm\": \"sha256\",")),
                ("malformed-json", _ => "{not json"),
                ("unpaired-surrogate", text => ReplaceRequired(text, "\"schema_version\": \"1.0\",", "\"extra\": \"\\uD800\",\n  \"schema_version\": \"1.0\","))
            };
            foreach (var mutation in textMutations)
            {
                string dir = CopyFixture("invalid-" + mutation.Name);
                string manifestPath = Path.Combine(dir, NreaVerifier.ManifestFileName);
                string original = File.ReadAllText(manifestPath, Encoding.UTF8);
                string mutated = mutation.Mutate(original);
                File.WriteAllText(manifestPath, mutated, Utf8NoBom);
                var result = NreaVerifier.VerifyManifest(dir);
                Check(!result.Ok && !result.ManifestOk, mutation.Name + " must be rejected");
                Check(result.Issues.Any(i => i.Kind == "manifest_invalid"), mutation.Name + " must report manifest_invalid");
            }

            string badUtf8Dir = CopyFixture("invalid-bad-utf8");
            File.WriteAllBytes(Path.Combine(badUtf8Dir, NreaVerifier.ManifestFileName), new byte[] { (byte)'"', 0xC3, (byte)'"' });
            var badUtf8Result = NreaVerifier.VerifyManifest(badUtf8Dir);
            Check(!badUtf8Result.Ok && !badUtf8Result.ManifestOk, "invalid UTF-8 manifest must be rejected");
            Check(badUtf8Result.Issues.Any(i => i.Kind == "manifest_invalid"), "invalid UTF-8 must report manifest_invalid");

            string bomDir = CopyFixture("invalid-bom");
            string bomManifest = Path.Combine(bomDir, NreaVerifier.ManifestFileName);
            byte[] bomBytes = new byte[] { 0xEF, 0xBB, 0xBF };
            File.WriteAllBytes(bomManifest, bomBytes.Concat(File.ReadAllBytes(Path.Combine(_fixtureDir, NreaVerifier.ManifestFileName))).ToArray());
            var bomResult = NreaVerifier.VerifyManifest(bomDir);
            Check(!bomResult.Ok && !bomResult.ManifestOk, "manifest with UTF-8 BOM must be rejected");
            Check(bomResult.Issues.Any(i => i.Kind == "manifest_invalid" && i.Detail.Contains("BOM", StringComparison.Ordinal)), "expected BOM manifest_invalid issue");

            bool canonicalThrew = false;
            try
            {
                NreaVerifier.CanonicalManifestBytes(Encoding.UTF8.GetBytes("{not json"));
            }
            catch (FormatException)
            {
                canonicalThrew = true;
            }
            Check(canonicalThrew, "CanonicalManifestBytes must throw FormatException on invalid manifest");
        }

        private static void TestUnsignedArtifact()
        {
            string dir = CopyFixture("unsigned");
            File.Delete(Path.Combine(dir, NreaVerifier.SignatureFileName));
            var required = NreaVerifier.VerifyManifest(dir, null, true, TestEd25519.Verify);
            Check(!required.Ok, "unsigned artifact must fail with requireSignature");
            Check(!required.SignaturePresent && required.Issues.Any(i => i.Kind == "unsigned"), "expected unsigned issue");

            var optional = NreaVerifier.VerifyManifest(dir, null, false, TestEd25519.Verify);
            Check(optional.Ok, "unsigned artifact should pass without requireSignature: " + FirstIssue(optional));
            Check(!optional.SignaturePresent && optional.SignatureVerified == null, "unsigned signature fields must stay unset");
        }

        private static void TestOversizedManifestAndSignature()
        {
            string manifestDir = CopyFixture("oversize-manifest");
            string manifestPath = Path.Combine(manifestDir, NreaVerifier.ManifestFileName);
            using (var fs = new FileStream(manifestPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.SetLength(16L * 1024 * 1024 + 1);
            }
            var manifestResult = NreaVerifier.VerifyManifest(manifestDir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!manifestResult.Ok && !manifestResult.ManifestOk, "oversized manifest must fail");
            Check(manifestResult.ManifestPresent, "oversized manifest should be reported present");
            Check(
                manifestResult.Issues.Any(i => i.Kind == "manifest_invalid" && i.Detail.Contains("exceeds", StringComparison.Ordinal)),
                "expected manifest_invalid exceeds issue: " + FirstIssue(manifestResult));

            string sigDir = CopyFixture("oversize-signature");
            string sigPath = Path.Combine(sigDir, NreaVerifier.SignatureFileName);
            using (var fs = new FileStream(sigPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.SetLength(1024L * 1024 + 1);
            }
            var sigResult = NreaVerifier.VerifyManifest(sigDir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!sigResult.Ok, "oversized signature must fail");
            Check(
                sigResult.SignaturePresent && sigResult.SignatureVerified == false && sigResult.SignatureTrusted == false,
                "oversized signature must fail closed");
            Check(
                sigResult.Issues.Any(i => i.Kind == "signature_invalid" && i.Detail.Contains("exceeds", StringComparison.Ordinal)),
                "expected signature_invalid exceeds issue: " + FirstIssue(sigResult));
        }

        private static void TestLinkedDirectorySkipped()
        {
            string dir = CopyFixture("linked-dir");
            string outsideDir = Path.Combine(_tmpRoot, "outside-dir");
            Directory.CreateDirectory(outsideDir);
            File.WriteAllText(Path.Combine(outsideDir, "extra.txt"), "not listed\n", Utf8NoBom);
            string link = Path.Combine(dir, "linked-dir");
            if (!TryCreateDirectoryLink(link, outsideDir))
                throw new SkipTestException("directory link/junction creation unavailable");
            var links = new List<string> { link };

            try
            {
                string rootLink = Path.Combine(_tmpRoot, "linked-root");
                if (!TryCreateDirectoryLink(rootLink, _fixtureDir))
                    throw new SkipTestException("directory link/junction creation unavailable");
                links.Add(rootLink);

                var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
                Check(result.Ok, "linked directory must be skipped: " + FirstIssue(result));
                Check(
                    !result.Issues.Any(i => i.Path.StartsWith("linked-dir", StringComparison.Ordinal)),
                    "linked directory must not produce issues");

                bool rootRejected = false;
                try
                {
                    NreaVerifier.VerifyManifest(rootLink, _publicKeyHex, true, TestEd25519.Verify);
                }
                catch (IOException ex) when (ex.Message.Contains("symlink or reparse point root", StringComparison.Ordinal))
                {
                    rootRejected = true;
                }
                Check(rootRejected, "symlinked/reparse root must be rejected with IOException");

                // Reparse-point manifest/signature/file entries are rejected or skipped even when
                // file symlink creation privileges are unavailable (junction fallback on Windows).
                string reparseManifestDir = CopyFixture("reparse-manifest");
                string reparseManifestPath = Path.Combine(reparseManifestDir, NreaVerifier.ManifestFileName);
                File.Delete(reparseManifestPath);
                if (!TryCreateDirectoryLink(reparseManifestPath, outsideDir))
                    throw new SkipTestException("directory link/junction creation unavailable");
                links.Add(reparseManifestPath);
                var reparseManifest = NreaVerifier.VerifyManifest(reparseManifestDir, _publicKeyHex, false, TestEd25519.Verify);
                Check(!reparseManifest.Ok && !reparseManifest.ManifestOk, "reparse-point manifest must fail closed");
                Check(
                    reparseManifest.Issues.Any(i => i.Kind == "manifest_invalid" && i.Detail.Contains("regular file", StringComparison.Ordinal)),
                    "expected manifest_invalid not-regular-file issue: " + FirstIssue(reparseManifest));

                string reparseSigDir = CopyFixture("reparse-signature");
                string reparseSigPath = Path.Combine(reparseSigDir, NreaVerifier.SignatureFileName);
                File.Delete(reparseSigPath);
                if (!TryCreateDirectoryLink(reparseSigPath, outsideDir))
                    throw new SkipTestException("directory link/junction creation unavailable");
                links.Add(reparseSigPath);
                var reparseSig = NreaVerifier.VerifyManifest(reparseSigDir, _publicKeyHex, true, TestEd25519.Verify);
                Check(
                    !reparseSig.Ok && reparseSig.SignaturePresent && reparseSig.SignatureVerified == false && reparseSig.SignatureTrusted == false,
                    "reparse-point signature must fail closed");
                Check(
                    reparseSig.Issues.Any(i => i.Kind == "signature_invalid" && i.Detail.Contains("regular file", StringComparison.Ordinal)),
                    "expected signature_invalid not-regular-file issue: " + FirstIssue(reparseSig));
                var reparseSigOptional = NreaVerifier.VerifyManifest(reparseSigDir, null, false, TestEd25519.Verify);
                Check(
                    !reparseSigOptional.Ok && reparseSigOptional.SignatureVerified == false,
                    "reparse-point signature must fail closed even when signature is not required");

                string reparseFileDir = CopyFixture("reparse-file");
                string reparseFilePath = Path.Combine(reparseFileDir, "app.txt");
                File.Delete(reparseFilePath);
                if (!TryCreateDirectoryLink(reparseFilePath, outsideDir))
                    throw new SkipTestException("directory link/junction creation unavailable");
                links.Add(reparseFilePath);
                var reparseFile = NreaVerifier.VerifyManifest(reparseFileDir, _publicKeyHex, true, TestEd25519.Verify);
                Check(
                    !reparseFile.Ok && reparseFile.FilesMissing == 1 && reparseFile.FilesVerified == 6,
                    "reparse-point artifact entry must be skipped and reported missing");
                Check(
                    reparseFile.Issues.Any(i => i.Kind == "missing" && i.Path == "app.txt"),
                    "expected missing issue for reparse-point app.txt: " + FirstIssue(reparseFile));
            }
            finally
            {
                foreach (var created in links)
                {
                    try { Directory.Delete(created, false); } catch { }
                }
            }
        }

        private static void TestSymlinkedFilesNotFollowed()
        {
            string manifestDir = CopyFixture("symlink-manifest");
            string manifestPath = Path.Combine(manifestDir, NreaVerifier.ManifestFileName);
            string realManifest = Path.Combine(_tmpRoot, "real-manifest.json");
            File.Copy(manifestPath, realManifest);
            File.Delete(manifestPath);

            string sigDir = CopyFixture("symlink-signature");
            string sigPath = Path.Combine(sigDir, NreaVerifier.SignatureFileName);
            string realSig = Path.Combine(_tmpRoot, "real-signature.json");
            File.Copy(sigPath, realSig);
            File.Delete(sigPath);

            string fileDir = CopyFixture("symlink-file");
            string appPath = Path.Combine(fileDir, "app.txt");
            string outsideFile = Path.Combine(_tmpRoot, "outside-app.txt");
            File.WriteAllText(outsideFile, "hello nrea\n", Utf8NoBom);
            File.Delete(appPath);

            try
            {
                File.CreateSymbolicLink(manifestPath, realManifest);
                File.CreateSymbolicLink(sigPath, realSig);
                File.CreateSymbolicLink(appPath, outsideFile);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException || ex is PlatformNotSupportedException)
            {
                throw new SkipTestException("file symlink creation unavailable: " + ex.Message);
            }

            var manifestResult = NreaVerifier.VerifyManifest(manifestDir, _publicKeyHex, false, TestEd25519.Verify);
            Check(!manifestResult.Ok && !manifestResult.ManifestOk, "symlinked manifest must fail closed");
            Check(
                manifestResult.Issues.Any(i => i.Kind == "manifest_invalid"),
                "expected manifest_invalid for symlinked manifest: " + FirstIssue(manifestResult));

            var sigResult = NreaVerifier.VerifyManifest(sigDir, _publicKeyHex, true, TestEd25519.Verify);
            Check(
                !sigResult.Ok && sigResult.SignaturePresent && sigResult.SignatureVerified == false && sigResult.SignatureTrusted == false,
                "symlinked signature must fail closed");
            Check(
                sigResult.Issues.Any(i => i.Kind == "signature_invalid"),
                "expected signature_invalid for symlinked signature: " + FirstIssue(sigResult));

            var sigOptional = NreaVerifier.VerifyManifest(sigDir, null, false, TestEd25519.Verify);
            Check(
                !sigOptional.Ok && sigOptional.SignatureVerified == false,
                "symlinked signature must fail closed even when signature is not required");

            var fileResult = NreaVerifier.VerifyManifest(fileDir, _publicKeyHex, true, TestEd25519.Verify);
            Check(
                !fileResult.Ok && fileResult.FilesMissing == 1 && fileResult.FilesVerified == 6,
                "symlinked artifact file must be skipped and reported missing");
            Check(
                fileResult.Issues.Any(i => i.Kind == "missing" && i.Path == "app.txt"),
                "expected missing issue for symlinked app.txt: " + FirstIssue(fileResult));
        }

        private static void TestUnreadableUnexpectedFileFailsClosed()
        {
            if (!OperatingSystem.IsWindows())
                throw new SkipTestException("exclusive file lock simulation requires Windows");
            string dir = CopyFixture("unreadable-unexpected");
            string extra = Path.Combine(dir, "locked-extra.bin");
            File.WriteAllBytes(extra, new byte[] { 1, 2, 3 });
            using (var lockStream = new FileStream(extra, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
                Check(!result.Ok, "unreadable unexpected file must fail verification");
                Check(
                    result.FilesUnexpected == 1,
                    "unreadable unexpected file must increment FilesUnexpected, got " + result.FilesUnexpected);
                Check(
                    result.Issues.Any(i => i.Kind == "unexpected" && i.Path == "locked-extra.bin"),
                    "expected unexpected issue for locked-extra.bin: " + FirstIssue(result));
            }
        }

        private static void TestSafeExceptionMessageRedactsPaths()
        {
            var method = typeof(NreaVerifier).GetMethod(
                "SafeExceptionMessage",
                BindingFlags.NonPublic | BindingFlags.Static);
            Check(method != null, "SafeExceptionMessage helper must exist");
            string Redact(string message)
            {
                try
                {
                    return (string)method!.Invoke(null, new object[] { new IOException(message) })!;
                }
                catch (TargetInvocationException ex) when (ex.InnerException != null)
                {
                    throw ex.InnerException;
                }
            }
            Check(
                Redact("access to '/root/secret' failed") == "access to '<path>' failed",
                "POSIX /root path must be redacted: " + Redact("access to '/root/secret' failed"));
            Check(
                Redact("access to '/srv/data/secret' failed") == "access to '<path>' failed",
                "POSIX /srv path must be redacted: " + Redact("access to '/srv/data/secret' failed"));
            Check(
                Redact("access to '/home/user/secret' failed") == "access to '<path>' failed",
                "POSIX /home path must be redacted: " + Redact("access to '/home/user/secret' failed"));
            Check(
                Redact(@"C:\work\secret") == "<path>",
                "Windows drive path must be redacted");
            Check(
                Redact(@"\\server\share\file") == "<path>",
                "UNC path must be redacted");
            Check(
                Redact("access to '/Users/First Last/secret' failed") == "access to '<path>' failed",
                "POSIX path with spaces must be redacted through whitespace: " + Redact("access to '/Users/First Last/secret' failed"));
            Check(
                Redact("'/home/Test User/my file.txt'") == "'<path>'",
                "POSIX path with spaces must be fully redacted: " + Redact("'/home/Test User/my file.txt'"));
            Check(
                Redact(@"'\\server\My Share\file'") == "'<path>'",
                "UNC path with spaces must be fully redacted: " + Redact(@"'\\server\My Share\file'"));
            Check(
                Redact("manifest exceeds size limit (16 bytes)") == "manifest exceeds size limit (16 bytes)",
                "controlled non-path messages must be preserved");
        }

        private static void TestUnreadableSubdirectoryFailsClosed()
        {
            string dir = CopyFixture("unreadable-subdir");
            string locked = Path.Combine(dir, "locked-dir");
            Directory.CreateDirectory(locked);
            string hidden = Path.Combine(locked, "hidden-extra.bin");
            File.WriteAllBytes(hidden, new byte[] { 4, 5, 6 });
            string restoreFailure = "";
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    if (RunIcacls(locked, "/deny", "*S-1-1-0:(RD)") != 0)
                        throw new SkipTestException("icacls deny setup is unavailable");
                }
                else
                {
                    if (string.Equals(Environment.UserName, "root", StringComparison.Ordinal))
                        throw new SkipTestException("root can list mode-000 directories");
                    try
                    {
                        File.SetUnixFileMode(locked, UnixFileMode.None);
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException || ex is PlatformNotSupportedException)
                    {
                        throw new SkipTestException("chmod 000 setup is unavailable: " + ex.GetType().Name);
                    }
                }

                var result = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
                Check(!result.Ok, "unreadable subdirectory must fail verification");
                var incomplete = result.Issues.FirstOrDefault(i => i.Kind == "verification_incomplete");
                Check(incomplete != null, "expected verification_incomplete directory issue: " + FirstIssue(result));
                Check(
                    incomplete!.Detail.Contains("cannot enumerate directory", StringComparison.Ordinal) &&
                        incomplete.Detail.Contains("locked-dir", StringComparison.Ordinal),
                    "expected verification_incomplete directory issue with relative path: " + incomplete.Detail);
                Check(
                    !incomplete.Detail.Contains(dir, StringComparison.OrdinalIgnoreCase) &&
                        !incomplete.Detail.Contains(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase),
                    "issue detail must not leak an absolute local path: " + incomplete.Detail);
                Check(
                    result.Notes.Any(n => n.Contains("INCOMPLETE", StringComparison.Ordinal)),
                    "expected incomplete note for unreadable subdirectory");
            }
            finally
            {
                if (OperatingSystem.IsWindows())
                {
                    int restoreExit = RunIcacls(locked, "/remove:d", "*S-1-1-0");
                    if (restoreExit != 0)
                        restoreFailure = "icacls restore failed with exit " + restoreExit.ToString(CultureInfo.InvariantCulture);
                }
                else
                {
                    try
                    {
                        if (Directory.Exists(locked))
                        {
                            File.SetUnixFileMode(locked,
                                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                        }
                    }
                    catch (Exception ex)
                    {
                        restoreFailure = "chmod restore failed: " + ex.GetType().Name;
                    }
                }
            }

            if (restoreFailure.Length != 0)
                throw new Exception("failed to restore fixture permissions: " + restoreFailure);
            var restoredResult = NreaVerifier.VerifyManifest(dir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!restoredResult.Ok, "restored fixture still has an unexpected file");
            Check(
                restoredResult.Issues.Any(i => i.Kind == "unexpected" && i.Path == "locked-dir/hidden-extra.bin"),
                "restored walk should find the unexpected file: " + FirstIssue(restoredResult));
        }

        private static int RunIcacls(string path, string verb, string sid)
        {
            try
            {
                var psi = new ProcessStartInfo("icacls")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                psi.ArgumentList.Add(path);
                psi.ArgumentList.Add(verb);
                psi.ArgumentList.Add(sid);
                using var proc = Process.Start(psi);
                if (proc == null)
                    return -1;
                proc.StandardOutput.ReadToEnd();
                proc.StandardError.ReadToEnd();
                proc.WaitForExit();
                return proc.ExitCode;
            }
            catch
            {
                return -1;
            }
        }

        private static void TestBoundedWalk()
        {
            string deepDir = CopyFixture("deep-walk");
            string cur = deepDir;
            for (int i = 1; i <= 33; i++)
            {
                cur = Path.Combine(cur, "d" + i.ToString(CultureInfo.InvariantCulture));
                Directory.CreateDirectory(cur);
            }
            File.WriteAllText(Path.Combine(cur, "deep.txt"), "deep\n", Utf8NoBom);
            var deepResult = NreaVerifier.VerifyManifest(deepDir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!deepResult.Ok, "walk deeper than 32 directories must fail verification");
            Check(
                deepResult.Issues.Any(i => i.Kind == "verification_incomplete" && i.Detail.Contains("max depth 32", StringComparison.Ordinal)),
                "expected max depth verification_incomplete issue: " + FirstIssue(deepResult));
            Check(
                deepResult.Notes.Any(n => n.Contains("INCOMPLETE", StringComparison.Ordinal)),
                "expected incomplete note for depth truncation");

            string manyDir = CopyFixture("many-files");
            string bulk = Path.Combine(manyDir, "bulk");
            for (int d = 0; d < 20; d++)
            {
                string sub = Path.Combine(bulk, "b" + d.ToString("00", CultureInfo.InvariantCulture));
                Directory.CreateDirectory(sub);
                for (int f = 0; f < 1001; f++)
                {
                    string path = Path.Combine(sub, "f" + f.ToString("0000", CultureInfo.InvariantCulture));
                    using (File.Create(path))
                    {
                    }
                }
            }
            var manyResult = NreaVerifier.VerifyManifest(manyDir, _publicKeyHex, true, TestEd25519.Verify);
            Check(!manyResult.Ok, "walk with more than 20,000 files must fail verification");
            Check(
                manyResult.Issues.Any(i => i.Kind == "verification_incomplete" && i.Detail.Contains("max files 20000", StringComparison.Ordinal)),
                "expected max files verification_incomplete issue: " + FirstIssue(manyResult));
            Check(
                manyResult.Notes.Any(n => n.Contains("INCOMPLETE", StringComparison.Ordinal)),
                "expected incomplete note for file-count truncation");
        }

        private static void TestIssueCap()
        {
            string dir = CopyFixture("issue-cap");
            string manifestPath = Path.Combine(dir, NreaVerifier.ManifestFileName);
            var node = ParseObject(manifestPath);
            var files = node["files"]!.AsArray();
            for (int i = 0; i < 10_001; i++)
            {
                files.Add(new JsonObject
                {
                    ["path"] = "missing/f" + i.ToString(CultureInfo.InvariantCulture) + ".txt",
                    ["size"] = 1,
                    ["sha256"] = new string('0', 64)
                });
            }
            node["file_count"] = files.Count;
            node["total_bytes"] = node["total_bytes"]!.GetValue<long>() + 10_001;
            WriteJson(manifestPath, node);
            var result = NreaVerifier.VerifyManifest(dir, null, false, null);
            Check(!result.Ok, "manifest with many missing entries must fail");
            Check(result.Issues.Count == 10_000, "issues must be capped at 10000, got " + result.Issues.Count);
            Check(result.FilesMissing == 10_001, "missing counter must count all entries, got " + result.FilesMissing);
        }

        private static bool TryCreateDirectoryLink(string linkPath, string targetPath)
        {
            try
            {
                Directory.CreateSymbolicLink(linkPath, targetPath);
                if (Directory.Exists(linkPath))
                    return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException || ex is PlatformNotSupportedException)
            {
                // fall through to a junction fallback on Windows
            }
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    var psi = new ProcessStartInfo("cmd.exe")
                    {
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true,
                        Arguments = "/c mklink /J \"" + linkPath.Replace("\"", "") + "\" \"" + targetPath.Replace("\"", "") + "\""
                    };
                    Process? proc = Process.Start(psi);
                    if (proc != null)
                    {
                        using (proc)
                        {
                            proc.StandardOutput.ReadToEnd();
                            proc.StandardError.ReadToEnd();
                            proc.WaitForExit();
                            if (proc.ExitCode == 0 && Directory.Exists(linkPath))
                                return true;
                        }
                    }
                }
                catch
                {
                    // junction creation unavailable
                }
            }
            return false;
        }

        private static string ReplaceRequired(string text, string oldValue, string newValue)
        {
            Check(text.Contains(oldValue, StringComparison.Ordinal), "fixture text missing expected fragment: " + oldValue);
            return text.Replace(oldValue, newValue, StringComparison.Ordinal);
        }

        private static JsonObject ParseObject(string path)
        {
            var node = JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8));
            Check(node is JsonObject, "expected JSON object in " + Path.GetFileName(path));
            return (JsonObject)node!;
        }

        private static void WriteJson(string path, JsonObject node)
        {
            File.WriteAllText(path, node.ToJsonString(IndentedJson) + "\n", Utf8NoBom);
        }

        private static string CopyFixture(string name)
        {
            string dest = Path.Combine(_tmpRoot, name);
            CopyDir(_fixtureDir, dest);
            return dest;
        }

        private static void CopyDir(string src, string dest)
        {
            Directory.CreateDirectory(dest);
            foreach (var file in Directory.GetFiles(src))
            {
                File.Copy(file, Path.Combine(dest, Path.GetFileName(file)));
            }
            foreach (var dir in Directory.GetDirectories(src))
            {
                CopyDir(dir, Path.Combine(dest, Path.GetFileName(dir)));
            }
        }

        private static string ReadPublicKeyHex(string path)
        {
            using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
            string? hex = doc.RootElement.TryGetProperty("public_key", out var el) && el.ValueKind == JsonValueKind.String
                ? el.GetString()
                : null;
            Check(hex != null && hex.Length == 64, "unexpected public key file shape");
            return hex!;
        }

        private static void RunNrea(params string[] args)
        {
            var psi = new ProcessStartInfo(_nreaBin)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (var arg in args)
            {
                psi.ArgumentList.Add(arg);
            }
            using var proc = Process.Start(psi);
            Check(proc != null, "failed to start nrea");
            string stdout = proc!.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            if (proc.ExitCode != 0)
            {
                throw new Exception("nrea " + args[0] + " failed with exit " + proc.ExitCode + ": " + stderr.Trim() + " " + stdout.Trim());
            }
        }

        private static string FirstIssue(NreaVerificationResult result)
        {
            if (result.Issues.Count == 0)
                return "no issues";
            var issue = result.Issues[0];
            return issue.Kind + " " + issue.Path + ": " + issue.Detail;
        }

        private static void Check(bool condition, string message)
        {
            if (!condition)
                throw new Exception(message);
        }
    }
}
