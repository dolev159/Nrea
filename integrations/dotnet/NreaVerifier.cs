// NREA application-side manifest verifier for .NET 8+ / .NET 10 (no external NuGet packages).
//
// What this verifies:
//   * nrea-manifest.json is present, parseable, and uses schema_version "1.0" / algorithm "sha256".
//   * Every listed file exists, matches the recorded size and SHA-256, and no unexpected files
//     are present (root-level "nrea-*" metadata files are ignored).
//   * Path traversal / absolute paths in manifest entries are rejected.
//
// Signature caveat (important):
//   .NET 8 and .NET 10 do not ship a public Ed25519 verification API in
//   System.Security.Cryptography. This class therefore does NOT fake Ed25519 verification.
//   - Integrity-only use: call VerifyManifest(dir) and check Ok. This proves the files match
//     the manifest, not who produced the manifest.
//   - Authenticity use: pass trustedPublicKeyHex (64-char hex) AND an ed25519Verifier callback
//     backed by a real Ed25519 implementation (for example NSec.Cryptography, libsodium, or a
//     platform library). The callback receives (publicKey32, message, signature64) and returns
//     true only when the signature is valid. If a trusted key is supplied without a verifier,
//     verification fails closed with a "signature_unverifiable" issue.
//   - Alternatively, verify signatures with the NREA CLI (`nrea verify --public-key ...`) or
//     the JavaScript verifier (integrations/javascript/verify-manifest.mjs, which uses Node's
//     built-in Ed25519 support).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Nrea.Verifier
{
    public sealed class NreaIssue
    {
        public string Kind { get; set; } = "";
        public string Path { get; set; } = "";
        public string Detail { get; set; } = "";
    }

    public sealed class NreaVerificationResult
    {
        /// <summary>True only when all checks that were requested passed.</summary>
        public bool Ok { get; set; }
        public bool ManifestPresent { get; set; }
        public bool ManifestOk { get; set; }
        public bool SignaturePresent { get; set; }
        /// <summary>Null when not evaluated (no signature or no verifier callback); otherwise the Ed25519 result.</summary>
        public bool? SignatureVerified { get; set; }
        /// <summary>
        /// Null when no trusted key was supplied. True only when the signature was actually
        /// verified with the callback AND the embedded key matches the trusted key.
        /// False on key mismatch, invalid signature, or when verification was impossible.
        /// </summary>
        public bool? SignatureTrusted { get; set; }
        public int FilesExpected { get; set; }
        public int FilesVerified { get; set; }
        public int FilesMissing { get; set; }
        public int FilesModified { get; set; }
        public int FilesUnexpected { get; set; }
        public List<NreaIssue> Issues { get; set; } = new List<NreaIssue>();
        public List<string> Notes { get; set; } = new List<string>();
    }

    public static class NreaVerifier
    {
        public const string ManifestFileName = "nrea-manifest.json";
        public const string SignatureFileName = "nrea-manifest.sig.json";
        public const string MetadataPrefix = "nrea-";

        private sealed class ExpectedFile
        {
            public string Path = "";
            public long Size;
            public string Sha256 = "";
        }

        /// <summary>
        /// Verify an artifact directory against nrea-manifest.json.
        /// </summary>
        /// <param name="artifactDir">Directory containing nrea-manifest.json.</param>
        /// <param name="trustedPublicKeyHex">
        /// Optional trusted Ed25519 public key as 64 hex characters. Requires <paramref name="ed25519Verifier"/>.
        /// </param>
        /// <param name="requireSignature">When true, a missing nrea-manifest.sig.json fails verification.</param>
        /// <param name="ed25519Verifier">
        /// Optional Ed25519 verification callback: (publicKey32, message, signature64) => valid.
        /// The message is the raw nrea-manifest.json file bytes.
        /// </param>
        public static NreaVerificationResult VerifyManifest(
            string artifactDir,
            string? trustedPublicKeyHex = null,
            bool requireSignature = false,
            Func<byte[], byte[], byte[], bool>? ed25519Verifier = null)
        {
            if (string.IsNullOrWhiteSpace(artifactDir))
                throw new ArgumentException("artifact directory is required", nameof(artifactDir));
            var root = System.IO.Path.GetFullPath(artifactDir);
            if (!Directory.Exists(root))
                throw new DirectoryNotFoundException("artifact directory does not exist: " + artifactDir);

            var result = new NreaVerificationResult();
            var manifestPath = System.IO.Path.Combine(root, ManifestFileName);
            var sigPath = System.IO.Path.Combine(root, SignatureFileName);

            string? trustedHex = null;
            string? trustedError = null;
            if (!string.IsNullOrWhiteSpace(trustedPublicKeyHex))
            {
                if (TryNormalizeHexKey(trustedPublicKeyHex!, out var normalized))
                    trustedHex = normalized;
                else
                    trustedError = "trusted public key must be 64 hex characters (32 bytes)";
            }

            byte[]? manifestBytes = null;
            if (!File.Exists(manifestPath))
            {
                AddIssue(result, "manifest_invalid", ManifestFileName, "manifest file is missing");
            }
            else
            {
                result.ManifestPresent = true;
                try
                {
                    manifestBytes = File.ReadAllBytes(manifestPath);
                }
                catch (Exception ex)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "cannot read manifest: " + ex.Message);
                }
            }

            var expected = new Dictionary<string, ExpectedFile>(StringComparer.Ordinal);
            if (manifestBytes != null)
            {
                ParseManifest(result, manifestBytes, expected);
            }

            if (result.ManifestOk)
            {
                result.FilesExpected = expected.Count;
                var present = new Dictionary<string, KeyValuePair<long, string>>(StringComparer.Ordinal);
                foreach (var rel in WalkFiles(root))
                {
                    var abs = System.IO.Path.Combine(root, rel.Replace('/', System.IO.Path.DirectorySeparatorChar));
                    try
                    {
                        var info = new FileInfo(abs);
                        long size = info.Length;
                        string hash;
                        using (var stream = File.OpenRead(abs))
                        {
                            hash = ToHex(SHA256.HashData(stream));
                        }
                        present[rel] = new KeyValuePair<long, string>(size, hash);
                    }
                    catch (Exception ex)
                    {
                        AddIssue(result, "missing", rel, "unreadable file: " + ex.Message);
                    }
                }

                foreach (var kv in expected.OrderBy(k => k.Key, StringComparer.Ordinal))
                {
                    var rec = kv.Value;
                    if (!present.TryGetValue(kv.Key, out var actual))
                    {
                        result.FilesMissing++;
                        AddIssue(result, "missing", kv.Key, "file listed in manifest is missing from artifact");
                        continue;
                    }
                    if (actual.Key != rec.Size || !string.Equals(actual.Value, rec.Sha256, StringComparison.Ordinal))
                    {
                        result.FilesModified++;
                        AddIssue(
                            result,
                            "modified",
                            kv.Key,
                            "expected sha256 " + rec.Sha256 + " (" + rec.Size + " bytes), found " + actual.Value + " (" + actual.Key + " bytes)");
                    }
                    else
                    {
                        result.FilesVerified++;
                    }
                }

                foreach (var rel in present.Keys.OrderBy(k => k, StringComparer.Ordinal))
                {
                    if (!expected.ContainsKey(rel))
                    {
                        result.FilesUnexpected++;
                        AddIssue(result, "unexpected", rel, "file is not listed in the manifest");
                    }
                }
            }

            VerifySignature(
                result,
                root,
                sigPath,
                manifestBytes,
                trustedHex,
                trustedError,
                requireSignature,
                ed25519Verifier);

            bool sigFailure =
                result.SignatureVerified == false ||
                result.SignatureTrusted == false ||
                (requireSignature && !result.SignaturePresent) ||
                (trustedError != null);

            result.Ok =
                result.ManifestPresent &&
                result.ManifestOk &&
                result.FilesMissing == 0 &&
                result.FilesModified == 0 &&
                result.FilesUnexpected == 0 &&
                !sigFailure &&
                !result.Issues.Any(i => i.Kind == "manifest_invalid");

            return result;
        }

        private static void ParseManifest(
            NreaVerificationResult result,
            byte[] manifestBytes,
            Dictionary<string, ExpectedFile> expected)
        {
            int issuesBefore = result.Issues.Count;
            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(manifestBytes);
            }
            catch (Exception ex)
            {
                AddIssue(result, "manifest_invalid", ManifestFileName, "cannot parse manifest: " + ex.Message);
                return;
            }

            using (doc)
            {
                var rootEl = doc.RootElement;
                if (rootEl.ValueKind != JsonValueKind.Object)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "manifest must be a JSON object");
                    return;
                }

                if (!rootEl.TryGetProperty("schema_version", out var sv) ||
                    sv.ValueKind != JsonValueKind.String || sv.GetString() != "1.0")
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "unsupported manifest schema_version");
                }
                if (!rootEl.TryGetProperty("algorithm", out var alg) ||
                    alg.ValueKind != JsonValueKind.String || alg.GetString() != "sha256")
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "unsupported manifest algorithm");
                }
                if (!rootEl.TryGetProperty("files", out var files) || files.ValueKind != JsonValueKind.Array)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "manifest files must be an array");
                }
                else
                {
                    int index = 0;
                    foreach (var rec in files.EnumerateArray())
                    {
                        if (rec.ValueKind != JsonValueKind.Object)
                        {
                            AddIssue(result, "manifest_invalid", ManifestFileName, "files[" + index + "] is not an object");
                            index++;
                            continue;
                        }
                        string? path = rec.TryGetProperty("path", out var pEl) && pEl.ValueKind == JsonValueKind.String
                            ? pEl.GetString()
                            : null;
                        if (!IsSafeManifestPath(path))
                        {
                            AddIssue(
                                result,
                                "manifest_invalid",
                                ManifestFileName,
                                "files[" + index + "] has an unsafe or invalid path");
                            index++;
                            continue;
                        }
                        if (!rec.TryGetProperty("size", out var sizeEl) ||
                            sizeEl.ValueKind != JsonValueKind.Number ||
                            !sizeEl.TryGetInt64(out long size) ||
                            size < 0)
                        {
                            AddIssue(result, "manifest_invalid", ManifestFileName, "files[" + index + "] (" + path + ") has an invalid size");
                            index++;
                            continue;
                        }
                        string? sha = rec.TryGetProperty("sha256", out var shaEl) && shaEl.ValueKind == JsonValueKind.String
                            ? shaEl.GetString()
                            : null;
                        if (!IsHexOfLength(sha, 64))
                        {
                            AddIssue(result, "manifest_invalid", ManifestFileName, "files[" + index + "] (" + path + ") has an invalid sha256");
                            index++;
                            continue;
                        }
                        if (expected.ContainsKey(path!))
                        {
                            AddIssue(result, "manifest_invalid", ManifestFileName, "duplicate manifest entry for " + path);
                            index++;
                            continue;
                        }
                        expected[path!] = new ExpectedFile
                        {
                            Path = path!,
                            Size = size,
                            Sha256 = sha!.ToLowerInvariant()
                        };
                        index++;
                    }
                }
            }

            result.ManifestOk = result.Issues.Count == issuesBefore;
        }

        private static void VerifySignature(
            NreaVerificationResult result,
            string root,
            string sigPath,
            byte[]? manifestBytes,
            string? trustedHex,
            string? trustedError,
            bool requireSignature,
            Func<byte[], byte[], byte[], bool>? ed25519Verifier)
        {
            if (trustedError != null)
            {
                result.SignatureTrusted = false;
                AddIssue(result, "signature_invalid", SignatureFileName, trustedError);
            }

            if (!File.Exists(sigPath))
            {
                if (trustedHex != null && trustedError == null)
                {
                    result.SignatureTrusted = false;
                    AddIssue(result, "signature_invalid", SignatureFileName, "trusted public key supplied but no signature file was found");
                }
                if (requireSignature)
                {
                    AddIssue(result, "unsigned", SignatureFileName, "policy requires a signed manifest but no signature file was found");
                }
                else
                {
                    result.Notes.Add("Manifest is unsigned; integrity only (no authenticity). Use protect --sign-key to sign.");
                }
                return;
            }

            result.SignaturePresent = true;
            if (manifestBytes == null)
            {
                result.SignatureVerified = false;
                if (trustedHex != null) result.SignatureTrusted = false;
                AddIssue(result, "signature_invalid", SignatureFileName, "cannot verify signature without manifest bytes");
                return;
            }

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(File.ReadAllText(sigPath, Encoding.UTF8));
            }
            catch (Exception ex)
            {
                result.SignatureVerified = false;
                if (trustedHex != null) result.SignatureTrusted = false;
                AddIssue(result, "signature_invalid", SignatureFileName, "parse signature: " + ex.Message);
                return;
            }

            using (doc)
            {
                var env = doc.RootElement;
                if (env.ValueKind != JsonValueKind.Object)
                {
                    FailSignature(result, trustedHex, "signature envelope must be a JSON object");
                    return;
                }
                string? algorithm = GetString(env, "algorithm");
                if (algorithm != "ed25519")
                {
                    FailSignature(result, trustedHex, "unsupported signature algorithm: " + (algorithm ?? "<missing>"));
                    return;
                }
                string? publicKey = GetString(env, "public_key");
                if (!IsHexOfLength(publicKey, 64))
                {
                    FailSignature(result, trustedHex, "bad public key hex");
                    return;
                }
                string? signature = GetString(env, "signature");
                if (!IsHexOfLength(signature, 128))
                {
                    FailSignature(result, trustedHex, "bad signature hex");
                    return;
                }
                string? manifestSha = GetString(env, "manifest_sha256");
                if (!IsHexOfLength(manifestSha, 64))
                {
                    FailSignature(result, trustedHex, "bad manifest_sha256 hex");
                    return;
                }

                string embeddedHex = publicKey!.ToLowerInvariant();
                string actualHash = ToHex(SHA256.HashData(manifestBytes));
                if (!string.Equals(actualHash, manifestSha!.ToLowerInvariant(), StringComparison.Ordinal))
                {
                    FailSignature(result, trustedHex, "manifest_sha256 in signature envelope does not match manifest bytes");
                    return;
                }

                if (trustedHex != null && !string.Equals(trustedHex, embeddedHex, StringComparison.Ordinal))
                {
                    result.SignatureTrusted = false;
                    FailSignature(result, trustedHex, "signature was made with a different public key than the trusted key");
                    return;
                }

                if (ed25519Verifier == null)
                {
                    if (trustedHex != null)
                    {
                        // Fail closed: a trusted key was supplied but Ed25519 cannot be checked here.
                        result.SignatureTrusted = false;
                        AddIssue(
                            result,
                            "signature_unverifiable",
                            SignatureFileName,
                            "trusted public key supplied, but no ed25519Verifier callback was provided; .NET has no built-in Ed25519 API. Supply a verifier (e.g. NSec) or verify with the NREA CLI.");
                    }
                    else
                    {
                        result.Notes.Add(
                            "Signature file is present but Ed25519 verification was not performed (no ed25519Verifier callback supplied). Integrity only; use the NREA CLI or JavaScript verifier for authenticity.");
                    }
                    return;
                }

                bool valid;
                try
                {
                    valid = ed25519Verifier(
                        FromHex(embeddedHex),
                        manifestBytes,
                        FromHex(signature!));
                }
                catch (Exception ex)
                {
                    FailSignature(result, trustedHex, "Ed25519 verifier threw: " + ex.Message);
                    return;
                }

                if (!valid)
                {
                    result.SignatureVerified = false;
                    result.SignatureTrusted = trustedHex != null ? false : (bool?)null;
                    AddIssue(result, "signature_invalid", SignatureFileName, "Ed25519 signature verification failed");
                    return;
                }

                result.SignatureVerified = true;
                if (trustedHex != null)
                {
                    result.SignatureTrusted = true;
                }
                else
                {
                    result.SignatureTrusted = null;
                    result.Notes.Add(
                        "Signature is cryptographically valid against the embedded public key, but no trusted public key was supplied. Pass trustedPublicKeyHex to establish trust.");
                }
            }
        }

        private static void FailSignature(NreaVerificationResult result, string? trustedHex, string detail)
        {
            result.SignatureVerified = false;
            if (trustedHex != null) result.SignatureTrusted = false;
            AddIssue(result, "signature_invalid", SignatureFileName, detail);
        }

        private static string? GetString(JsonElement obj, string name)
        {
            return obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
                ? el.GetString()
                : null;
        }

        private static IEnumerable<string> WalkFiles(string root)
        {
            var files = new List<string>();
            WalkDir(new DirectoryInfo(root), "", true, files);
            files.Sort(StringComparer.Ordinal);
            return files;
        }

        private static void WalkDir(DirectoryInfo dir, string relPrefix, bool isRoot, List<string> files)
        {
            FileSystemInfo[] entries;
            try
            {
                entries = dir.GetFileSystemInfos();
            }
            catch
            {
                return;
            }
            Array.Sort(entries, (a, b) => string.CompareOrdinal(a.Name, b.Name));
            foreach (var entry in entries)
            {
                string rel = relPrefix.Length == 0 ? entry.Name : relPrefix + "/" + entry.Name;
                if (entry is DirectoryInfo sub)
                {
                    if (isRoot && sub.Name == ".git") continue;
                    if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    WalkDir(sub, rel, false, files);
                }
                else if (entry is FileInfo)
                {
                    if (IsMetadataFile(rel)) continue;
                    files.Add(rel);
                }
            }
        }

        public static bool IsMetadataFile(string relPath)
        {
            return relPath.IndexOf('/') < 0 && relPath.StartsWith(MetadataPrefix, StringComparison.Ordinal);
        }

        private static bool IsSafeManifestPath(string? p)
        {
            if (string.IsNullOrEmpty(p)) return false;
            if (p!.IndexOf('\\') >= 0 || p.IndexOf('\0') >= 0) return false;
            if (p.StartsWith("/", StringComparison.Ordinal)) return false;
            if (p.IndexOf(':') >= 0) return false;
            var parts = p.Split('/');
            foreach (var seg in parts)
            {
                if (seg.Length == 0 || seg == "." || seg == "..") return false;
            }
            return true;
        }

        private static bool IsHexOfLength(string? value, int length)
        {
            if (value == null || value.Length != length) return false;
            foreach (char c in value)
            {
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        private static bool TryNormalizeHexKey(string value, out string normalized)
        {
            var trimmed = value.Trim();
            if (!IsHexOfLength(trimmed, 64))
            {
                normalized = "";
                return false;
            }
            normalized = trimmed.ToLowerInvariant();
            return true;
        }

        private static byte[] FromHex(string hex)
        {
            var bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            }
            return bytes;
        }

        private static string ToHex(byte[] bytes)
        {
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes)
            {
                sb.Append(b.ToString("x2"));
            }
            return sb.ToString();
        }

        private static void AddIssue(NreaVerificationResult result, string kind, string path, string detail)
        {
            result.Issues.Add(new NreaIssue { Kind = kind, Path = path, Detail = detail });
        }
    }
}
