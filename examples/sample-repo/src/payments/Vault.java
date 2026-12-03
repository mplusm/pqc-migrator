import java.security.*;
import javax.crypto.*;

public class Vault {
    // Encrypts card data archived for 10 years
    public byte[] wrap(byte[] data) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        KeyPair kp = g.generateKeyPair();
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, kp.getPublic());
        return c.doFinal(data);
    }
    public byte[] sign(PrivateKey k, byte[] m) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k); s.update(m); return s.sign();
    }
}
