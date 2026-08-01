package com.teamsync.audit.sealer;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * Merkle tree over the archive, built the way RFC 6962 (Certificate Transparency) does it.
 *
 * <p>Two details are copied from that RFC deliberately, because the naive version of each is
 * exploitable:
 *
 * <ul>
 *   <li><b>Domain separation.</b> Leaves are hashed with a {@code 0x00} prefix and internal nodes
 *       with {@code 0x01}. Without it an attacker could present an internal node's pre-image as
 *       if it were a leaf, and claim an object was included when it never was.</li>
 *   <li><b>Odd nodes are promoted, not duplicated.</b> The common shortcut of duplicating the last
 *       node to pad a level lets two different object lists produce the same root
 *       (CVE-2012-2459), which would make the root worthless as evidence.</li>
 * </ul>
 *
 * <p>The leaf binds the object's key as well as its content hash. Hashing only the content would
 * leave the tree blind to an object being renamed, moved to another hour, or reordered — all of
 * which change what the archive means without changing any single object's bytes.
 */
public final class MerkleTree {

    private static final byte LEAF_PREFIX = 0x00;
    private static final byte NODE_PREFIX = 0x01;

    /** Root of an empty set. Distinct from any real root, and stable across runs. */
    public static final String EMPTY_ROOT = sha256Hex(new byte[]{LEAF_PREFIX});

    private MerkleTree() {
    }

    /**
     * @param leaves object key and content hash, in a deterministic order — the caller sorts by
     *               partition then offset, so an independent verifier reproduces the same tree
     * @return the root as lowercase hex
     */
    public static String root(List<Leaf> leaves) {
        if (leaves.isEmpty()) {
            return EMPTY_ROOT;
        }

        List<byte[]> level = new ArrayList<>(leaves.size());
        for (Leaf leaf : leaves) {
            level.add(hashLeaf(leaf));
        }

        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>((level.size() + 1) / 2);
            for (int i = 0; i < level.size(); i += 2) {
                if (i + 1 < level.size()) {
                    next.add(hashNode(level.get(i), level.get(i + 1)));
                } else {
                    // Promoted unchanged. Duplicating it here is the CVE-2012-2459 mistake.
                    next.add(level.get(i));
                }
            }
            level = next;
        }

        return HexFormat.of().formatHex(level.getFirst());
    }

    /** Combines already-computed roots into one — used to fold 24 hourly roots into a daily root. */
    public static String combine(List<String> roots) {
        List<Leaf> leaves = new ArrayList<>(roots.size());
        for (int i = 0; i < roots.size(); i++) {
            leaves.add(new Leaf(Integer.toString(i), roots.get(i)));
        }
        return root(leaves);
    }

    private static byte[] hashLeaf(Leaf leaf) {
        MessageDigest digest = digest();
        digest.update(LEAF_PREFIX);
        digest.update(leaf.key().getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 0x1f);   // separator, so key||hash cannot be re-split ambiguously
        digest.update(leaf.contentHash().getBytes(StandardCharsets.UTF_8));
        return digest.digest();
    }

    private static byte[] hashNode(byte[] left, byte[] right) {
        MessageDigest digest = digest();
        digest.update(NODE_PREFIX);
        digest.update(left);
        digest.update(right);
        return digest.digest();
    }

    private static String sha256Hex(byte[] input) {
        return HexFormat.of().formatHex(digest().digest(input));
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is mandated by the JLS and must be present", e);
        }
    }

    /**
     * One archived object as it enters the tree.
     *
     * @param key         object key, bound into the leaf so a rename or move is detectable
     * @param contentHash the object's SHA-256, taken from its stored metadata
     */
    public record Leaf(String key, String contentHash) {
    }
}
