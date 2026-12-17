// NREA application-side manifest verifier for .NET 8+ / .NET 10 (no external NuGet packages).
//
// What this verifies:
//   * nrea-manifest.json is present, parseable, and uses schema_version "1.0" / algorithm "sha256".
//   * Every listed file exists, matches the recorded size and SHA-256, and no unexpected files
//     are present (root-level "nrea-*" metadata files are ignored).
//   * Path traversal / absolute paths in manifest entries are rejected.
//   * Bounds and symlinks: manifest reads are limited to 16 MiB, signature reads to 1 MiB,
//     the artifact walk to depth 32 / 20,000 files / 4 GiB total / 2 GiB per file, and
//     recorded issues to 10,000. Files are hashed in bounded streaming chunks. Symlinks and
//     reparse points are never followed: a linked/reparse root throws IOException, a linked/
//     reparse manifest fails as manifest_invalid, a linked/reparse signature fails as
//     signature_invalid, and linked files/directories encountered by the walk are skipped.
//   * When nrea-manifest.sig.json is present, its manifest_sha256 and Ed25519 signature are
//     checked against the canonical manifest bytes (matching nrea verify and the JS/Java/Python
//     verifiers): serde_json pretty serialization of the Manifest struct with files sorted by
//     path (UTF-8 byte order), file_count/total_bytes recomputed, fixed field order, 2-space
//     indentation and a trailing "\n". A reformatted or reordered manifest therefore still
//     verifies as long as its canonical form matches what was signed.
//
// Signature caveat (important):
//   .NET 8 and .NET 10 do not ship a public Ed25519 verification API in
//   System.Security.Cryptography. This class therefore does NOT fake Ed25519 verification.
//   - Integrity-only use: call VerifyManifest(dir) and check Ok. This proves the files match
//     the manifest, not who produced the manifest.
//   - Authenticity use: pass trustedPublicKeyHex (64-char hex) AND an ed25519Verifier callback
//     backed by a real Ed25519 implementation (for example NSec.Cryptography, libsodium, or a
//     platform library). The callback receives (publicKey32, canonicalManifestBytes, signature64)
//     and returns true only when the signature is valid. If a trusted key is supplied without a
//     verifier, verification fails closed with a "signature_unverifiable" issue.
//   - Alternatively, verify signatures with the NREA CLI (`nrea verify --public-key ...`) or
//     the JavaScript verifier (integrations/javascript/verify-manifest.mjs, which uses Node's
//     built-in Ed25519 support).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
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

        private const int MaxJsonDepth = 64;
        private const int MaxPathLength = 4096;
        private const long MaxManifestBytes = 16L * 1024 * 1024;
        private const long MaxSignatureBytes = 1024L * 1024;
        private const int MaxWalkDepth = 32;
        private const int MaxFiles = 20_000;
        private const long MaxFileBytes = 2L * 1024 * 1024 * 1024;
        private const long MaxTotalBytes = 4L * 1024 * 1024 * 1024;
        private const int MaxIssues = 10_000;
        private const int HashChunkBytes = 1024 * 1024;

        private static readonly UTF8Encoding Utf8NoBom =
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        private sealed class ExpectedFile
        {
            public string Path = "";
            public long Size;
            public string Sha256 = "";
        }

        private sealed class ManifestFileRecord
        {
            public string Path = "";
            public long Size;
            public string Sha256 = "";
        }

        private sealed class ParsedManifest
        {
            public byte[] CanonicalBytes = Array.Empty<byte>();
        }

        private sealed class WalkState
        {
            public readonly List<string> Files = new List<string>();
            public bool Truncated;
            public string? TruncationDetail;
        }

        private sealed class TotalBytesExceededException : Exception
        {
            public TotalBytesExceededException(string message) : base(message)
            {
            }
        }

        private sealed class Utf8ByteComparer : IComparer<string>
        {
            public static readonly Utf8ByteComparer Instance = new Utf8ByteComparer();

            public int Compare(string? x, string? y)
            {
                byte[] a = Utf8NoBom.GetBytes(x ?? "");
                byte[] b = Utf8NoBom.GetBytes(y ?? "");
                return a.AsSpan().SequenceCompareTo(b.AsSpan());
            }
        }

        /// <summary>
        /// Verify an artifact directory against nrea-manifest.json.
        /// </summary>
        /// <param name="artifactDir">Directory containing nrea-manifest.json.</param>
        /// <param name="trustedPublicKeyHex">
        /// Optional trusted Ed25519 public key as 64 hex characters. Requires <paramref name="ed25519Verifier"/>.
        /// </param>
        /// <param name="requireSignature">Require a trusted publisher and successful Ed25519 verification.</param>
        /// <param name="ed25519Verifier">
        /// Optional Ed25519 verification callback: (publicKey32, message, signature64) => valid.
        /// The message is the canonical manifest bytes (the same bytes nrea verify signs:
        /// serde_json pretty serialization with files sorted by path, file_count/total_bytes
        /// recomputed, fixed field order, two-space indentation and a trailing newline), NOT the
        /// raw nrea-manifest.json file bytes.
        /// </param>
        public static NreaVerificationResult VerifyManifest(
            string artifactDir,
            string? trustedPublicKeyHex = null,
            bool requireSignature = false,
            Func<byte[], byte[], byte[], bool>? ed25519Verifier = null)
        {
            if (string.IsNullOrWhiteSpace(artifactDir))
                throw new ArgumentException("artifact directory is required", nameof(artifactDir));
            var root = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(artifactDir));
            FileAttributes rootAttrs;
            try
            {
                rootAttrs = File.GetAttributes(root);
            }
            catch (Exception ex) when (ex is FileNotFoundException || ex is DirectoryNotFoundException)
            {
                if (HasLinkTarget(root))
                    throw new IOException("refusing to verify a symlink or reparse point root");
                throw new DirectoryNotFoundException("artifact directory does not exist: " + artifactDir);
            }
            catch (Exception ex)
            {
                throw new IOException("cannot stat artifact directory: " + SafeExceptionMessage(ex), ex);
            }
            if ((rootAttrs & FileAttributes.ReparsePoint) != 0 || HasLinkTarget(root))
                throw new IOException("refusing to verify a symlink or reparse point root");
            if ((rootAttrs & FileAttributes.Directory) == 0 || !Directory.Exists(root))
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
            bool manifestStatFailed = false;
            bool manifestEntryExists = false;
            try
            {
                manifestEntryExists = TryGetEntryExistsNoFollow(manifestPath, out _);
            }
            catch (Exception ex)
            {
                manifestStatFailed = true;
                AddIssue(result, "manifest_invalid", ManifestFileName, "cannot stat manifest: " + SafeExceptionMessage(ex));
            }
            if (!manifestStatFailed)
            {
                if (!manifestEntryExists)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "manifest file is missing");
                }
                else
                {
                    result.ManifestPresent = true;
                    try
                    {
                        manifestBytes = ReadRegularBounded(manifestPath, MaxManifestBytes, "manifest");
                    }
                    catch (Exception ex)
                    {
                        AddIssue(result, "manifest_invalid", ManifestFileName, "cannot read manifest: " + SafeExceptionMessage(ex));
                    }
                }
            }

            var expected = new Dictionary<string, ExpectedFile>(StringComparer.Ordinal);
            ParsedManifest? parsed = null;
            if (manifestBytes != null)
            {
                parsed = ParseManifest(result, manifestBytes, expected);
            }
            byte[]? canonicalBytes = parsed?.CanonicalBytes;
            bool walkTruncated = false;

            if (result.ManifestOk && parsed != null)
            {
                result.FilesExpected = expected.Count;
                var present = new Dictionary<string, KeyValuePair<long, string>>(StringComparer.Ordinal);
                var walk = WalkFiles(root);
                if (walk.Truncated)
                {
                    walkTruncated = true;
                    AddIssue(result, "verification_incomplete", ".", walk.TruncationDetail ?? "artifact walk was truncated");
                    result.Notes.Add("Verification walk was truncated by policy limits; result is INCOMPLETE (not verified).");
                }
                long totalBytes = 0;
                var unreadable = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var rel in walk.Files)
                {
                    var abs = System.IO.Path.Combine(root, rel.Replace('/', System.IO.Path.DirectorySeparatorChar));
                    try
                    {
                        var actual = HashFileBounded(abs, MaxFileBytes, MaxTotalBytes - totalBytes);
                        totalBytes += actual.Size;
                        present[rel] = new KeyValuePair<long, string>(actual.Size, actual.Sha256);
                    }
                    catch (TotalBytesExceededException ex)
                    {
                        walkTruncated = true;
                        AddIssue(result, "verification_incomplete", rel, SafeExceptionMessage(ex));
                        if (!result.Notes.Any(n => n.Contains("INCOMPLETE", StringComparison.Ordinal)))
                        {
                            result.Notes.Add("Verification walk was truncated by policy limits; result is INCOMPLETE (not verified).");
                        }
                        break;
                    }
                    catch (Exception ex)
                    {
                        unreadable[rel] = SafeExceptionMessage(ex);
                    }
                }

                foreach (var kv in expected.OrderBy(k => k.Key, Utf8ByteComparer.Instance))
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

                foreach (var rel in present.Keys.OrderBy(k => k, Utf8ByteComparer.Instance))
                {
                    if (!expected.ContainsKey(rel))
                    {
                        result.FilesUnexpected++;
                        AddIssue(result, "unexpected", rel, "file is not listed in the manifest");
                    }
                }

                // An unexpected entry that could not be hashed (locked/unreadable or
                // over the per-file bound) must fail closed instead of disappearing
                // from both counters and Ok.
                foreach (var kv in unreadable.OrderBy(k => k.Key, Utf8ByteComparer.Instance))
                {
                    if (!expected.ContainsKey(kv.Key))
                    {
                        result.FilesUnexpected++;
                        AddIssue(result, "unexpected", kv.Key, "unreadable unexpected file: " + kv.Value);
                    }
                }
            }

            VerifySignature(
                result,
                root,
                sigPath,
                canonicalBytes,
                trustedHex,
                trustedError,
                requireSignature,
                ed25519Verifier);

            bool sigFailure =
                result.SignatureVerified == false ||
                result.SignatureTrusted == false ||
                (requireSignature && result.SignatureTrusted != true) ||
                (trustedError != null);

            result.Ok =
                result.ManifestPresent &&
                result.ManifestOk &&
                !walkTruncated &&
                result.FilesMissing == 0 &&
                result.FilesModified == 0 &&
                result.FilesUnexpected == 0 &&
                !sigFailure &&
                !result.Issues.Any(i => i.Kind == "manifest_invalid");

            return result;
        }

        /// <summary>
        /// Parse and strictly validate manifest JSON bytes, then return the canonical manifest bytes
        /// (the bytes signed by nrea protect --sign-key / checked by nrea verify).
        /// Throws <see cref="FormatException"/> when the manifest is invalid.
        /// </summary>
        public static byte[] CanonicalManifestBytes(byte[] manifestBytes)
        {
            if (manifestBytes == null) throw new ArgumentNullException(nameof(manifestBytes));
            var result = new NreaVerificationResult();
            var expected = new Dictionary<string, ExpectedFile>(StringComparer.Ordinal);
            var parsed = ParseManifest(result, manifestBytes, expected);
            if (parsed == null)
            {
                string detail = result.Issues.Count > 0 ? result.Issues[0].Detail : "invalid manifest";
                throw new FormatException(detail);
            }
            return parsed.CanonicalBytes;
        }

        private static ParsedManifest? ParseManifest(
            NreaVerificationResult result,
            byte[] manifestBytes,
            Dictionary<string, ExpectedFile> expected)
        {
            int issuesBefore = result.Issues.Count;
            JsonDocument doc;
            try
            {
                doc = ParseJsonStrict(manifestBytes);
            }
            catch (FormatException ex)
            {
                AddIssue(result, "manifest_invalid", ManifestFileName, "cannot parse manifest: " + SafeExceptionMessage(ex));
                return null;
            }

            var records = new List<ManifestFileRecord>();
            long fileCount = 0;
            long totalBytes = 0;
            using (doc)
            {
                var rootEl = doc.RootElement;
                if (rootEl.ValueKind != JsonValueKind.Object)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "manifest must be a JSON object");
                    return null;
                }

                string schema;
                string algorithm;
                try
                {
                    schema = RequireString(rootEl, "schema_version");
                    algorithm = RequireString(rootEl, "algorithm");
                    fileCount = RequireNonNegativeInteger(rootEl, "file_count");
                    totalBytes = RequireNonNegativeInteger(rootEl, "total_bytes");
                }
                catch (FormatException ex)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, SafeExceptionMessage(ex));
                    return null;
                }
                if (schema != "1.0")
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "unsupported manifest schema_version");
                }
                if (algorithm != "sha256")
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "unsupported manifest algorithm");
                }

                if (!rootEl.TryGetProperty("files", out var files) || files.ValueKind != JsonValueKind.Array)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "manifest files must be an array");
                    return null;
                }

                int index = 0;
                foreach (var rec in files.EnumerateArray())
                {
                    int current = index++;
                    if (rec.ValueKind != JsonValueKind.Object)
                    {
                        AddIssue(result, "manifest_invalid", ManifestFileName, "files[" + current + "] is not an object");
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
                            "files[" + current + "] has an unsafe or invalid path");
                        continue;
                    }
                    if (!TryGetNonNegativeInteger(rec, "size", out long size))
                    {
                        AddIssue(result, "manifest_invalid", ManifestFileName, "files[" + current + "] (" + path + ") has an invalid size");
                        continue;
                    }
                    string? sha = rec.TryGetProperty("sha256", out var shaEl) && shaEl.ValueKind == JsonValueKind.String
                        ? shaEl.GetString()
                        : null;
                    if (!IsHexOfLength(sha, 64))
                    {
                        AddIssue(result, "manifest_invalid", ManifestFileName, "files[" + current + "] (" + path + ") has an invalid sha256");
                        continue;
                    }
                    if (expected.ContainsKey(path!))
                    {
                        AddIssue(result, "manifest_invalid", ManifestFileName, "duplicate manifest entry for " + path);
                        continue;
                    }
                    expected[path!] = new ExpectedFile
                    {
                        Path = path!,
                        Size = size,
                        Sha256 = sha!.ToLowerInvariant()
                    };
                    records.Add(new ManifestFileRecord
                    {
                        Path = path!,
                        Size = size,
                        Sha256 = sha!
                    });
                }
            }

            if (result.Issues.Count == issuesBefore)
            {
                if (fileCount != records.Count)
                {
                    AddIssue(
                        result,
                        "manifest_invalid",
                        ManifestFileName,
                        "manifest file_count " + fileCount + " does not match files length " + records.Count);
                }
                ulong computedTotal = 0;
                bool overflow = false;
                foreach (var rec in records)
                {
                    try
                    {
                        computedTotal = checked(computedTotal + (ulong)rec.Size);
                    }
                    catch (OverflowException)
                    {
                        overflow = true;
                        break;
                    }
                }
                if (overflow)
                {
                    AddIssue(result, "manifest_invalid", ManifestFileName, "manifest total_bytes overflow");
                }
                else if ((ulong)totalBytes != computedTotal)
                {
                    AddIssue(
                        result,
                        "manifest_invalid",
                        ManifestFileName,
                        "manifest total_bytes " + totalBytes + " does not match sum of file sizes " + computedTotal);
                }
            }

            if (result.Issues.Count != issuesBefore)
            {
                return null;
            }

            byte[] canonical;
            try
            {
                canonical = CanonicalizeManifest(records);
            }
            catch (Exception ex) when (ex is FormatException || ex is OverflowException)
            {
                AddIssue(result, "manifest_invalid", ManifestFileName, "cannot canonicalize manifest: " + SafeExceptionMessage(ex));
                return null;
            }

            result.ManifestOk = true;
            return new ParsedManifest { CanonicalBytes = canonical };
        }

        private static JsonDocument ParseJsonStrict(byte[] bytes)
        {
            if (bytes.Length == 0)
                throw new FormatException("empty JSON document");
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
                throw new FormatException("unexpected UTF-8 BOM");
            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(bytes, new JsonDocumentOptions
                {
                    MaxDepth = MaxJsonDepth,
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow
                });
            }
            catch (JsonException ex)
            {
                throw new FormatException(SafeExceptionMessage(ex));
            }
            try
            {
                ValidateJsonElement(doc.RootElement);
            }
            catch
            {
                doc.Dispose();
                throw;
            }
            return doc;
        }

        private static void ValidateJsonElement(JsonElement el)
        {
            switch (el.ValueKind)
            {
                case JsonValueKind.Object:
                    var seen = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var prop in el.EnumerateObject())
                    {
                        string name;
                        try
                        {
                            name = prop.Name;
                        }
                        catch (Exception ex) when (ex is InvalidOperationException || ex is JsonException || ex is ArgumentException)
                        {
                            throw new FormatException(SafeExceptionMessage(ex));
                        }
                        if (HasUnpairedSurrogate(name))
                            throw new FormatException("unpaired surrogate in string");
                        if (!seen.Add(name))
                            throw new FormatException("duplicate object key");
                        ValidateJsonElement(prop.Value);
                    }
                    break;
                case JsonValueKind.Array:
                    foreach (var item in el.EnumerateArray())
                    {
                        ValidateJsonElement(item);
                    }
                    break;
                case JsonValueKind.String:
                    string s;
                    try
                    {
                        s = el.GetString() ?? "";
                    }
                    catch (Exception ex) when (ex is InvalidOperationException || ex is JsonException || ex is ArgumentException)
                    {
                        throw new FormatException(SafeExceptionMessage(ex));
                    }
                    if (HasUnpairedSurrogate(s))
                        throw new FormatException("unpaired surrogate in string");
                    break;
                default:
                    break;
            }
        }

        private static bool HasUnpairedSurrogate(string s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1]))
                        return true;
                    i++;
                }
                else if (char.IsLowSurrogate(c))
                {
                    return true;
                }
            }
            return false;
        }

        private static string RequireString(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String)
                throw new FormatException("missing or non-string field: " + name);
            return el.GetString() ?? "";
        }

        private static long RequireNonNegativeInteger(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number)
                throw new FormatException("missing or non-integer field: " + name);
            if (!TryGetNonNegativeInteger(obj, name, out long value))
                throw new FormatException("field is not a non-negative integer: " + name);
            return value;
        }

        private static bool TryGetNonNegativeInteger(JsonElement obj, string name, out long value)
        {
            value = 0;
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number)
                return false;
            string raw = el.GetRawText();
            if (raw.Length == 0 || (raw.Length > 1 && raw[0] == '0'))
                return false;
            foreach (char c in raw)
            {
                if (c < '0' || c > '9')
                    return false;
            }
            return long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        }

        /// <summary>
        /// Canonical manifest bytes matching nrea-integrity canonical_manifest_bytes:
        /// serde_json::to_string_pretty of the Manifest struct with files sorted by path
        /// (UTF-8 byte order), file_count and total_bytes recomputed, fixed field order,
        /// two-space indentation and a trailing newline.
        /// </summary>
        private static byte[] CanonicalizeManifest(List<ManifestFileRecord> files)
        {
            var sorted = new List<ManifestFileRecord>(files);
            sorted.Sort((a, b) => Utf8ByteComparer.Instance.Compare(a.Path, b.Path));
            ulong totalBytes = 0;
            foreach (var rec in sorted)
            {
                totalBytes = checked(totalBytes + (ulong)rec.Size);
            }

            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"schema_version\": \"1.0\",\n");
            sb.Append("  \"algorithm\": \"sha256\",\n");
            sb.Append("  \"file_count\": ").Append(sorted.Count.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"total_bytes\": ").Append(totalBytes.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            if (sorted.Count == 0)
            {
                sb.Append("  \"files\": []\n");
            }
            else
            {
                sb.Append("  \"files\": [\n");
                for (int i = 0; i < sorted.Count; i++)
                {
                    var rec = sorted[i];
                    sb.Append("    {\n");
                    sb.Append("      \"path\": ");
                    AppendJsonString(sb, rec.Path);
                    sb.Append(",\n");
                    sb.Append("      \"size\": ").Append(rec.Size.ToString(CultureInfo.InvariantCulture)).Append(",\n");
                    sb.Append("      \"sha256\": ");
                    AppendJsonString(sb, rec.Sha256);
                    sb.Append("\n    }");
                    if (i + 1 < sorted.Count)
                        sb.Append(',');
                    sb.Append('\n');
                }
                sb.Append("  ]\n");
            }
            sb.Append("}\n");
            return Utf8NoBom.GetBytes(sb.ToString());
        }

        /// <summary>Escape a string like serde_json (minimal escapes, raw non-ASCII, lowercase \u00xx).</summary>
        private static void AppendJsonString(StringBuilder sb, string value)
        {
            sb.Append('"');
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '"':
                        sb.Append("\\\"");
                        break;
                    case '\\':
                        sb.Append("\\\\");
                        break;
                    case '\b':
                        sb.Append("\\b");
                        break;
                    case '\f':
                        sb.Append("\\f");
                        break;
                    case '\n':
                        sb.Append("\\n");
                        break;
                    case '\r':
                        sb.Append("\\r");
                        break;
                    case '\t':
                        sb.Append("\\t");
                        break;
                    default:
                        if (c < 0x20)
                        {
                            sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else if (char.IsHighSurrogate(c))
                        {
                            if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                                throw new FormatException("unpaired surrogate in string");
                            sb.Append(c).Append(value[i + 1]);
                            i++;
                        }
                        else if (char.IsLowSurrogate(c))
                        {
                            throw new FormatException("unpaired surrogate in string");
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            sb.Append('"');
        }

        private static void VerifySignature(
            NreaVerificationResult result,
            string root,
            string sigPath,
            byte[]? canonicalBytes,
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

            bool sigExists;
            try
            {
                sigExists = TryGetEntryExistsNoFollow(sigPath, out _);
            }
            catch (Exception ex)
            {
                result.SignatureVerified = false;
                if (trustedHex != null) result.SignatureTrusted = false;
                AddIssue(result, "signature_invalid", SignatureFileName, "cannot stat signature: " + SafeExceptionMessage(ex));
                return;
            }
            if (!sigExists)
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
            if (canonicalBytes == null)
            {
                result.SignatureVerified = false;
                if (trustedHex != null) result.SignatureTrusted = false;
                AddIssue(result, "signature_invalid", SignatureFileName, "cannot verify signature without a valid manifest");
                return;
            }

            byte[] sigBytes;
            try
            {
                sigBytes = ReadRegularBounded(sigPath, MaxSignatureBytes, "signature");
            }
            catch (Exception ex)
            {
                FailSignature(result, trustedHex, SafeExceptionMessage(ex));
                return;
            }

            JsonDocument doc;
            try
            {
                doc = ParseJsonStrict(sigBytes);
            }
            catch (Exception ex)
            {
                result.SignatureVerified = false;
                if (trustedHex != null) result.SignatureTrusted = false;
                AddIssue(result, "signature_invalid", SignatureFileName, "parse signature: " + SafeExceptionMessage(ex));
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
                if (!env.TryGetProperty("schema_version", out var svEl) || svEl.ValueKind != JsonValueKind.String)
                {
                    FailSignature(result, trustedHex, "signature envelope has no schema_version");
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
                string actualHash = ToHex(SHA256.HashData(canonicalBytes));
                if (!string.Equals(actualHash, manifestSha!.ToLowerInvariant(), StringComparison.Ordinal))
                {
                    FailSignature(result, trustedHex, "manifest_sha256 in signature envelope does not match canonical manifest bytes");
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
                    if (trustedHex != null || requireSignature)
                    {
                        if (trustedHex != null) result.SignatureTrusted = false;
                        AddIssue(
                            result,
                            "signature_unverifiable",
                            SignatureFileName,
                            "Publisher verification requires a trusted public key and an ed25519Verifier callback. Supply both or verify with the NREA CLI.");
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
                        canonicalBytes,
                        FromHex(signature!));
                }
                catch (Exception ex)
                {
                    FailSignature(result, trustedHex, "Ed25519 verifier threw: " + SafeExceptionMessage(ex));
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
                else if (requireSignature && trustedError == null)
                {
                    AddIssue(result, "signature_untrusted", SignatureFileName,
                        "Signature is valid only against the embedded key. Supply trustedPublicKeyHex to establish trust.");
                }
                else if (trustedError == null)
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

        private static string SafeExceptionMessage(Exception ex)
        {
            // Filesystem exception messages commonly include absolute local paths (and
            // potentially usernames); redact absolute paths while keeping controlled text.
            string message = ex.Message ?? "";
            message = System.Text.RegularExpressions.Regex.Replace(
                message,
                @"(?i)(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^'""\r\n]*",
                "<path>");
            message = System.Text.RegularExpressions.Regex.Replace(
                message,
                @"(?i)\\\\[^'""\r\n]+",
                "<path>");
            message = System.Text.RegularExpressions.Regex.Replace(
                message,
                @"(?i)(?<![\w.-])/[^'""\r\n]+",
                "<path>");
            return message;
        }

        private static string? GetString(JsonElement obj, string name)
        {
            return obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
                ? el.GetString()
                : null;
        }

        private static WalkState WalkFiles(string root)
        {
            var state = new WalkState();
            WalkDir(new DirectoryInfo(root), "", true, 0, state);
            state.Files.Sort(StringComparer.Ordinal);
            return state;
        }

        private static void WalkDir(DirectoryInfo dir, string relPrefix, bool isRoot, int depth, WalkState state)
        {
            if (state.Truncated)
                return;
            FileSystemInfo[] entries;
            try
            {
                entries = dir.GetFileSystemInfos();
            }
            catch (Exception ex)
            {
                state.Truncated = true;
                state.TruncationDetail =
                    "cannot enumerate directory " + (relPrefix.Length == 0 ? "." : relPrefix) + ": " + ex.GetType().Name;
                return;
            }
            Array.Sort(entries, (a, b) => string.CompareOrdinal(a.Name, b.Name));
            foreach (var entry in entries)
            {
                if (state.Truncated)
                    return;
                string rel = relPrefix.Length == 0 ? entry.Name : relPrefix + "/" + entry.Name;
                if (IsReparseOrSymlink(entry))
                    continue;
                if (entry is DirectoryInfo sub)
                {
                    if (isRoot && sub.Name == ".git") continue;
                    int nextDepth = depth + 1;
                    if (nextDepth > MaxWalkDepth)
                    {
                        state.Truncated = true;
                        state.TruncationDetail = "artifact walk exceeded max depth " + MaxWalkDepth;
                        return;
                    }
                    WalkDir(sub, rel, false, nextDepth, state);
                }
                else if (entry is FileInfo)
                {
                    if (IsMetadataFile(rel)) continue;
                    if (state.Files.Count >= MaxFiles)
                    {
                        state.Truncated = true;
                        state.TruncationDetail = "artifact walk exceeded max files " + MaxFiles;
                        return;
                    }
                    state.Files.Add(rel);
                }
            }
        }

        private static bool IsReparseOrSymlink(FileSystemInfo entry)
        {
            try
            {
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                    return true;
            }
            catch
            {
                return true;
            }
            try
            {
                if (entry.LinkTarget != null)
                    return true;
            }
            catch
            {
                return true;
            }
            return false;
        }

        private static bool HasLinkTarget(string path)
        {
            try
            {
                if (new FileInfo(path).LinkTarget != null)
                    return true;
            }
            catch
            {
                // not a link or cannot stat
            }
            try
            {
                if (new DirectoryInfo(path).LinkTarget != null)
                    return true;
            }
            catch
            {
                // not a link or cannot stat
            }
            return false;
        }

        private static bool TryGetEntryExistsNoFollow(string path, out FileAttributes attributes)
        {
            try
            {
                attributes = File.GetAttributes(path);
                return true;
            }
            catch (Exception ex) when (ex is FileNotFoundException || ex is DirectoryNotFoundException)
            {
                if (HasLinkTarget(path))
                {
                    attributes = FileAttributes.ReparsePoint;
                    return true;
                }
                attributes = default;
                return false;
            }
        }

        private static byte[] ReadRegularBounded(string path, long maxBytes, string label)
        {
            if (!TryGetEntryExistsNoFollow(path, out var attrs))
                throw new IOException(label + " is missing");
            if ((attrs & FileAttributes.ReparsePoint) != 0 ||
                (attrs & FileAttributes.Directory) != 0 ||
                HasLinkTarget(path))
            {
                throw new IOException(label + " is not a regular file");
            }
            long length;
            try
            {
                length = new FileInfo(path).Length;
            }
            catch (Exception ex)
            {
                throw new IOException("cannot stat " + label + ": " + SafeExceptionMessage(ex));
            }
            if (length > maxBytes)
                throw new IOException(label + " exceeds size limit (" + maxBytes + " bytes)");

            int capacity = (int)Math.Min(length, 64 * 1024);
            using var buffer = new MemoryStream(capacity);
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                64 * 1024,
                FileOptions.SequentialScan);
            byte[] chunk = new byte[64 * 1024];
            long total = 0;
            while (true)
            {
                int n = stream.Read(chunk, 0, chunk.Length);
                if (n <= 0)
                    break;
                total += n;
                if (total > maxBytes)
                    throw new IOException(label + " exceeds size limit (" + maxBytes + " bytes)");
                buffer.Write(chunk, 0, n);
            }
            return buffer.ToArray();
        }

        private static (long Size, string Sha256) HashFileBounded(string path, long maxFileBytes, long remainingTotalBytes)
        {
            if (!TryGetEntryExistsNoFollow(path, out var attrs))
                throw new IOException("file is missing");
            if ((attrs & FileAttributes.ReparsePoint) != 0 ||
                (attrs & FileAttributes.Directory) != 0 ||
                HasLinkTarget(path))
            {
                throw new IOException("not a regular file");
            }
            long length;
            try
            {
                length = new FileInfo(path).Length;
            }
            catch (Exception ex)
            {
                throw new IOException("cannot stat file: " + SafeExceptionMessage(ex));
            }
            if (length > maxFileBytes)
                throw new IOException("file exceeds max file bytes " + maxFileBytes);
            if (length > remainingTotalBytes)
                throw new TotalBytesExceededException("artifact exceeds max total bytes " + MaxTotalBytes);

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                HashChunkBytes,
                FileOptions.SequentialScan);
            byte[] buffer = new byte[HashChunkBytes];
            long counted = 0;
            while (true)
            {
                int n = stream.Read(buffer, 0, buffer.Length);
                if (n <= 0)
                    break;
                counted += n;
                if (counted > maxFileBytes)
                    throw new IOException("file exceeds max file bytes " + maxFileBytes);
                if (counted > remainingTotalBytes)
                    throw new TotalBytesExceededException("artifact exceeds max total bytes " + MaxTotalBytes);
                hash.AppendData(buffer, 0, n);
            }
            return (counted, ToHex(hash.GetHashAndReset()));
        }

        public static bool IsMetadataFile(string relPath)
        {
            return relPath.IndexOf('/') < 0 && relPath.StartsWith(MetadataPrefix, StringComparison.Ordinal);
        }

        private static bool IsSafeManifestPath(string? p)
        {
            if (string.IsNullOrEmpty(p)) return false;
            if (p!.Length > MaxPathLength) return false;
            if (p.IndexOf('\\') >= 0 || p.IndexOf(':') >= 0) return false;
            if (p.StartsWith("/", StringComparison.Ordinal)) return false;
            foreach (char c in p)
            {
                if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return false;
            }
            var parts = p.Split('/');
            foreach (var seg in parts)
            {
                if (seg.Length == 0 || seg == "." || seg == "..") return false;
                if (seg.EndsWith(".", StringComparison.Ordinal) || seg.EndsWith(" ", StringComparison.Ordinal)) return false;
                if (IsWindowsReservedName(seg)) return false;
            }
            return true;
        }

        private static bool IsWindowsReservedName(string segment)
        {
            int dot = segment.IndexOf('.');
            string baseName = dot >= 0 ? segment.Substring(0, dot) : segment;
            baseName = baseName.TrimEnd(' ').ToUpperInvariant();
            if (baseName == "CON" || baseName == "PRN" || baseName == "AUX" || baseName == "NUL") return true;
            if (baseName.Length == 4 &&
                (baseName.StartsWith("COM", StringComparison.Ordinal) || baseName.StartsWith("LPT", StringComparison.Ordinal)))
            {
                char d = baseName[3];
                return d >= '1' && d <= '9';
            }
            return false;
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
            if (result.Issues.Count >= MaxIssues)
                return;
            result.Issues.Add(new NreaIssue { Kind = kind, Path = path, Detail = detail });
        }
    }
}
