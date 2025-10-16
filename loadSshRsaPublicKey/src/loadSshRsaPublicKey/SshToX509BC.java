package loadSshRsaPublicKey;

import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

public class SshToX509BC {

    public static void main(String[] args) throws Exception {

        // --- 1. Load CA from PKCS12 keystore ---
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream("C:\\Users\\Pallab\\Desktop\\certs\\NEW\\keystore.p12")) {
            ks.load(fis, "password123".toCharArray());
        }

        String alias = ks.aliases().nextElement();
        PrivateKey caPrivateKey = (PrivateKey) ks.getKey(alias, "password123".toCharArray());
        X509Certificate caCert = (X509Certificate) ks.getCertificate(alias);

        // --- 2. Load SSH public key ---
        PublicKey sshPubKey = loadSshRsaPublicKey("C:\\Users\\Pallab\\Desktop\\certs\\NEW\\new_cert.pub");

        // --- 3. Build X.509 certificate ---
        X500Name issuer = new X500Name(caCert.getSubjectX500Principal().getName());
        X500Name subject = new X500Name("CN=SSHUser");
        BigInteger serial = new BigInteger(64, new SecureRandom());
        Date notBefore = new Date(System.currentTimeMillis());
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 24 * 60 * 60 * 1000);

        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuer, serial, notBefore, notAfter, subject, sshPubKey
        );

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(caPrivateKey);
        X509CertificateHolder certHolder = certBuilder.build(signer);
        X509Certificate newCert = new JcaX509CertificateConverter()
                .getCertificate(certHolder);

        // --- 4. Write certificate to PEM file ---
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(new FileWriter("C:\\Users\\Pallab\\Desktop\\certs\\NEW\\new_cert_x509.pem"))) {
            pemWriter.writeObject(newCert);
        }

        System.out.println("✅ New X.509 certificate created: new_cert_x509.pem");
    }

    // --- Helper method: parse SSH RSA public key ---
    public static PublicKey loadSshRsaPublicKey(String filename) throws Exception {
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String line = br.readLine().trim();
            if (!line.startsWith("ssh-rsa")) {
                throw new IllegalArgumentException("Not an RSA SSH key");
            }
            String base64 = line.split(" ")[1];
            byte[] bytes = Base64.getDecoder().decode(base64);

            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(bytes));

            int len = dis.readInt();
            byte[] type = new byte[len];
            dis.readFully(type);
            String keyType = new String(type);
            if (!"ssh-rsa".equals(keyType)) {
                throw new IllegalArgumentException("Unexpected key type " + keyType);
            }

            BigInteger e = readBigInt(dis);
            BigInteger n = readBigInt(dis);

            RSAPublicKeySpec spec = new RSAPublicKeySpec(n, e);
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        }
    }

    private static BigInteger readBigInt(DataInputStream dis) throws Exception {
        int len = dis.readInt();
        byte[] val = new byte[len];
        dis.readFully(val);
        return new BigInteger(val);
    }
}
