import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.CodeSigner;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.jar.JarFile;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Strict single-signer release policy for owner-built JAR files. */
public final class NreaJarPolicy {
    private static final long MIB = 1024L * 1024;
    private static final int MAX_ENTRIES = 10_000;
    private static final Pattern SIGNATURE = Pattern.compile("META-INF/([A-Z0-9_-]{1,8})\\.(SF|RSA|DSA|EC)");

    private NreaJarPolicy() {}

    private static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;

        Rejected(String reason) {
            super(reason);
        }
    }

    private static void require(boolean valid, String reason) throws Rejected {
        if (!valid) {
            throw new Rejected(reason);
        }
    }

    private static long consume(ZipFile archive, ZipEntry entry, byte[] buffer, long limit)
            throws IOException, Rejected {
        long size = 0;
        try (InputStream stream = archive.getInputStream(entry)) {
            int count;
            while ((count = stream.read(buffer)) != -1) {
                size += count;
                require(size <= limit, "size_limit");
            }
        }
        require(size == entry.getSize(), "size_mismatch");
        return size;
    }

    private static Set<String> inventory(Path path, byte[] buffer) throws IOException, Rejected {
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS), "not_regular");
        require(Files.size(path) <= 128 * MIB, "size_limit");
        Set<String> names = new HashSet<>();
        Set<String> payload = new HashSet<>();
        String signature = null;
        String block = null;
        long remaining = 256 * MIB;
        try (ZipFile archive = new ZipFile(path.toFile())) {
            require(archive.size() <= MAX_ENTRIES, "entry_limit");
            var entries = archive.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                require(names.add(name), "duplicate_entry");
                require(!name.isEmpty() && name.length() <= 1024 && !name.startsWith("/")
                        && !name.contains("//") && !name.contains("\\") && !name.contains(":")
                        && name.chars().noneMatch(Character::isISOControl), "entry_name");
                for (String part : name.split("/")) {
                    require(!part.equals(".") && !part.equals(".."), "entry_name");
                }
                long limit = 64 * MIB;
                var match = SIGNATURE.matcher(name);
                if (entry.isDirectory()) {
                    limit = 0;
                } else if (name.equals(JarFile.MANIFEST_NAME)) {
                    limit = MIB;
                } else if (match.matches()) {
                    limit = MIB;
                    if (match.group(2).equals("SF")) {
                        require(signature == null, "signature_layout");
                        signature = match.group(1);
                    } else {
                        require(block == null, "signature_layout");
                        block = match.group(1);
                    }
                } else {
                    payload.add(name);
                }
                require(entry.getSize() >= 0 && entry.getSize() <= Math.min(limit, remaining), "size_limit");
                remaining -= entry.getSize();
                if (!payload.contains(name)) {
                    consume(archive, entry, buffer, limit);
                }
            }
        }
        require(signature != null && signature.equals(block) && names.contains(JarFile.MANIFEST_NAME),
                "signature_layout");
        require(!payload.isEmpty(), "empty_payload");
        return payload;
    }

    private static int verify(Path path, byte[] pin) throws IOException, GeneralSecurityException, Rejected {
        byte[] buffer = new byte[32768];
        Set<String> payload = inventory(path, buffer);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (JarFile jar = new JarFile(path.toFile(), true)) {
            var manifest = jar.getManifest();
            require(manifest != null && manifest.getEntries().keySet().equals(payload), "inventory_mismatch");
            for (String name : payload) {
                var entry = jar.getJarEntry(name);
                require(entry != null, "inventory_mismatch");
                consume(jar, entry, buffer, entry.getSize());
                CodeSigner[] signers = entry.getCodeSigners();
                require(signers != null && signers.length == 1, "signer_count");
                var leaf = (X509Certificate) signers[0].getSignerCertPath().getCertificates().get(0);
                require(MessageDigest.isEqual(pin, digest.digest(leaf.getEncoded())), "signer_pin");
                leaf.checkValidity();
            }
        }
        return payload.size();
    }

    public static void main(String[] args) {
        if (args.length != 2 || !args[1].matches("[0-9a-fA-F]{64}")) {
            System.err.println("Usage: NreaJarPolicy <release.jar> <trusted-leaf-cert-sha256-hex>");
            System.exit(2);
        }
        String reason;
        try {
            int count = verify(Path.of(args[0]), HexFormat.of().parseHex(args[1]));
            System.out.println("{\"ok\":true,\"signed_payload_entries\":" + count + "}");
            return;
        } catch (Rejected error) {
            reason = error.getMessage();
        } catch (GeneralSecurityException | SecurityException error) {
            reason = "signature_or_certificate";
        } catch (IOException | RuntimeException error) {
            reason = "invalid_or_unreadable";
        }
        System.out.println("{\"ok\":false,\"reason\":\"" + reason + "\"}");
        System.exit(1);
    }
}
