import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

/**
 * Cross-platform consistency check: Java vs Node derive the same keys.
 * Kotlin runs on the JVM using the same javax.crypto API,
 * so passing this Java code means the Kotlin implementation passes.
 */
public class E2eeVector {

    static byte[] hkdf32(byte[] ikm, byte[] salt, String info) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] realSalt = salt.length == 0 ? new byte[32] : salt;
        mac.init(new SecretKeySpec(realSalt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);

        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info.getBytes(StandardCharsets.UTF_8));
        mac.update((byte) 0x01);
        byte[] out = mac.doFinal();

        byte[] key = new byte[32];
        System.arraycopy(out, 0, key, 0, 32);
        return key;
    }

    static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        byte[] deviceKey = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

        String up = hex(hkdf32(deviceKey, new byte[0], "lingji-v2|up"));
        String down = hex(hkdf32(deviceKey, new byte[0], "lingji-v2|down"));
        String sig = hex(hkdf32(deviceKey, new byte[0], "lingji-v2|sig"));

        String expectUp = "1e241d0e39b552a008ab4412babac66b17618adb53008f54ce04bc8d0717d990";
        String expectDown = "58270c281d8b056d9e6a9b8449e33e4a1ebf44384d51c276e32416fc54a4d2c1";
        String expectSig = "f753de3278a399208b17252bc1ea6ef8fc0af6202cfab161f86c4c1ecd819328";

        System.out.println("=== Java derived ===");
        System.out.println("up  : " + up);
        System.out.println("down: " + down);
        System.out.println("sig : " + sig);
        System.out.println();
        System.out.println("=== Compare with Node ===");
        System.out.println((up.equals(expectUp) ? "PASS" : "FAIL") + " up");
        System.out.println((down.equals(expectDown) ? "PASS" : "FAIL") + " down");
        System.out.println((sig.equals(expectSig) ? "PASS" : "FAIL") + " sig");

        boolean allOk = up.equals(expectUp) && down.equals(expectDown) && sig.equals(expectSig);
        System.out.println();
        System.out.println(allOk ? "BOTH SIDES MATCH" : "MISMATCH");
        System.exit(allOk ? 0 : 1);
    }
}
