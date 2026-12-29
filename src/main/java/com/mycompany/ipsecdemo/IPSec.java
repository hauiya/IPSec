package com.mycompany.ipsecdemo;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.DHPublicKeySpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Thu vien mat ma dung chung cho Client va Server.
 * Moi ham ung voi mot buoc trong RFC 7296 (IKEv2), RFC 4303 (ESP), RFC 4106 (AES-GCM trong ESP).
 */
public class IPSec {

    // ===================== 1. THAM SO CHUNG =====================

    // Nhom Diffie-Hellman 14: MODP 2048 bit (RFC 3526), muc MUST trong RFC 8247
    static final BigInteger P = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
          + "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
          + "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
          + "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
          + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
          + "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
          + "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
          + "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
          + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
          + "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
          + "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);
    static final BigInteger G = BigInteger.valueOf(2);
    static final int DH_LEN = 256;                 // 2048 bit = 256 byte

    // De xuat thuat toan (SA payload). Hai ben phai khop nhau.
    static final String DE_XUAT_IKE = "ENCR_AES_GCM_16_256+PRF_HMAC_SHA2_256+DH_GROUP_14";
    static final String DE_XUAT_ESP = "ESP+ENCR_AES_GCM_16_256+NO_ESN";

    // Do dai cac khoa (byte)
    static final int LEN_SK_D = 32;                // khoa goc de sinh khoa ESP
    static final int LEN_SK_E = 36;                // AES-256 (32) + salt GCM (4), RFC 4106
    static final int LEN_SK_P = 32;                // khoa dung khi tinh AUTH
    static final int LEN_NONCE = 32;

    static final SecureRandom RNG = new SecureRandom();

    // ===================== 2. TIEN ICH =====================

    static byte[] ngauNhien(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static int spiNgauNhien() {
        int spi = 0;
        while (spi == 0) spi = RNG.nextInt();      // SPI = 0 la gia tri danh rieng
        return spi;
    }

    static byte[] noi(byte[]... cacMang) {         // ghep nhieu mang byte: a | b | c
        int tong = 0;
        for (byte[] m : cacMang) tong += m.length;
        ByteBuffer bb = ByteBuffer.allocate(tong);
        for (byte[] m : cacMang) bb.put(m);
        return bb.array();
    }

    static byte[] cat(byte[] a, int tu, int doDai) {
        return Arrays.copyOfRange(a, tu, tu + doDai);
    }

    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static String chuoi(byte[] b) { return new String(b, StandardCharsets.UTF_8); }
    static String hex(byte[] b) { return HexFormat.of().formatHex(b); }
    static byte[] tuHex(String s) { return HexFormat.of().parseHex(s); }
    static String hex(int x) { return String.format("%08x", x); }
    static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }
    static byte[] tuB64(String s) { return Base64.getDecoder().decode(s); }

    static String ngan(byte[] b) {                 // in rut gon: 12 ky tu hex dau + do dai
        String h = hex(b);
        return (h.length() > 24 ? h.substring(0, 24) + "..." : h) + " (" + b.length + " byte)";
    }

    // Lay gia tri "khoa=gia tri" trong mot tin nhan; cac truong cach nhau bang dau phan cach
    static String lay(String tinNhan, String khoa, String phanCach) {
        for (String phan : tinNhan.split(java.util.regex.Pattern.quote(phanCach))) {
            int i = phan.indexOf('=');
            if (i > 0 && phan.substring(0, i).equals(khoa)) return phan.substring(i + 1);
        }
        return null;
    }

    // ===================== 3. DIFFIE-HELLMAN =====================

    static KeyPair taoKhoaDH() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(new DHParameterSpec(P, G));
        return kpg.generateKeyPair();
    }

    // Gia tri cong khai g^x mod p, dua ve dung 256 byte nhu payload KE cua IKEv2
    static byte[] khoaCongKhai(KeyPair kp) {
        BigInteger y = ((DHPublicKey) kp.getPublic()).getY();
        return veDoDai(y.toByteArray(), DH_LEN);
    }

    // Tinh bi mat chung g^ir tu khoa rieng cua minh va gia tri KE cua ben kia
    static byte[] tinhBiMatChung(KeyPair cuaMinh, byte[] keBenKia) throws Exception {
        BigInteger y = new BigInteger(1, keBenKia);
        // Kiem tra gia tri nhan duoc: phai nam trong khoang (1, p-1), tranh gia tri yeu
        if (y.compareTo(BigInteger.ONE) <= 0 || y.compareTo(P.subtract(BigInteger.ONE)) >= 0)
            throw new SecurityException("Giá trị KE không hợp lệ");
        PublicKey pub = KeyFactory.getInstance("DH").generatePublic(new DHPublicKeySpec(y, P, G));
        KeyAgreement ka = KeyAgreement.getInstance("DH");
        ka.init(cuaMinh.getPrivate());
        ka.doPhase(pub, true);
        return veDoDai(ka.generateSecret(), DH_LEN);
    }

    static byte[] veDoDai(byte[] b, int n) {       // bo byte 0 thua o dau / them 0 vao dau
        if (b.length == n) return b;
        byte[] kq = new byte[n];
        if (b.length > n) System.arraycopy(b, b.length - n, kq, 0, n);
        else System.arraycopy(b, 0, kq, n - b.length, b.length);
        return kq;
    }

    // ===================== 4. PRF, PRF+ VA AUTH (RFC 7296) =====================

    // prf = HMAC-SHA-256
    static byte[] prf(byte[] khoa, byte[] duLieu) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(khoa, "HmacSHA256"));
        return mac.doFinal(duLieu);
    }

    // prf+ (muc 2.13): T1 = prf(K, S | 0x01), T2 = prf(K, T1 | S | 0x02), ...
    static byte[] prfPlus(byte[] k, byte[] s, int doDai) throws Exception {
        byte[] kq = new byte[0];
        byte[] t = new byte[0];
        for (int i = 1; kq.length < doDai; i++) {
            t = prf(k, noi(t, s, new byte[]{(byte) i}));
            kq = noi(kq, t);
        }
        return cat(kq, 0, doDai);
    }

    // AUTH bang khoa chia se truoc (muc 2.15):
    // AUTH = prf( prf(Shared Secret, "Key Pad for IKEv2"), <SignedOctets> )
    static byte[] tinhAuth(String psk, byte[] signedOctets) throws Exception {
        byte[] khoaDem = prf(utf8(psk), utf8("Key Pad for IKEv2"));
        return prf(khoaDem, signedOctets);
    }

    static boolean bangNhau(byte[] a, byte[] b) {  // so sanh thoi gian hang so
        return MessageDigest.isEqual(a, b);
    }

    // ===================== 5. MA HOA PAYLOAD SK CUA IKE (AES-GCM) =====================

    // skE = 32 byte khoa + 4 byte salt. Ket qua: IV (8 byte) | ban ma | the xac thuc (16 byte)
    static byte[] maHoaSK(byte[] skE, byte[] aad, byte[] banRo) throws Exception {
        byte[] iv = ngauNhien(8);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cat(skE, 0, 32), "AES"),
               new GCMParameterSpec(128, noi(cat(skE, 32, 4), iv)));
        c.updateAAD(aad);
        return noi(iv, c.doFinal(banRo));
    }

    static byte[] giaiMaSK(byte[] skE, byte[] aad, byte[] duLieu) throws Exception {
        byte[] iv = cat(duLieu, 0, 8);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cat(skE, 0, 32), "AES"),
               new GCMParameterSpec(128, noi(cat(skE, 32, 4), iv)));
        c.updateAAD(aad);
        return c.doFinal(duLieu, 8, duLieu.length - 8);   // the sai -> AEADBadTagException
    }

    // ===================== 6. ESP (RFC 4303 + RFC 4106) =====================

    // Mot SA mot chieu: SPI, khoa, salt, so thu tu (chieu gui), cua so chong phat lai (chieu nhan)
    static class EspSA {
        final String ten;
        final int spi;
        final byte[] khoa;      // 32 byte AES-256
        final byte[] salt;      // 4 byte
        long soThuTu = 0;       // chieu gui: tang dan tu 1
        final CuaSoChongPhatLai cuaSo = new CuaSoChongPhatLai();

        EspSA(String ten, int spi, byte[] khoa, byte[] salt) {
            this.ten = ten; this.spi = spi; this.khoa = khoa; this.salt = salt;
        }
    }

    // Ket qua sau khi giai ma mot goi ESP hop le
    static class GoiESP {
        int spi; long soThuTu; int nextHeader; byte[] duLieu;
    }

    // Goi bi huy (sai SPI, phat lai, sai ICV, sai dinh dang)
    static class GoiBiHuy extends Exception {
        GoiBiHuy(String lyDo) { super(lyDo); }
    }

    // Dong goi ESP:  SPI(4) | Seq(4) | IV(8) | AES-GCM( du lieu | dem | do dai dem | next header ) | ICV(16)
    static byte[] maHoaESP(EspSA sa, int nextHeader, byte[] duLieu) throws Exception {
        if (sa.soThuTu == 0xFFFFFFFFL)
            throw new IllegalStateException("Số thứ tự đã hết, phải tạo SA mới (rekey)");
        sa.soThuTu++;
        int doDaiDem = (4 - (duLieu.length + 2) % 4) % 4;   // canh le 4 byte
        byte[] dem = new byte[doDaiDem];
        for (int i = 0; i < doDaiDem; i++) dem[i] = (byte) (i + 1); // 1, 2, 3 ... (RFC 4303)
        byte[] banRo = noi(duLieu, dem, new byte[]{(byte) doDaiDem, (byte) nextHeader});

        byte[] tieuDe = ByteBuffer.allocate(8).putInt(sa.spi).putInt((int) sa.soThuTu).array();
        byte[] iv = ByteBuffer.allocate(8).putLong(sa.soThuTu).array(); // IV lay tu so thu tu: khong bao gio lap
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sa.khoa, "AES"),
               new GCMParameterSpec(128, noi(sa.salt, iv)));
        c.updateAAD(tieuDe);                        // AAD = SPI | Seq: khong ma hoa nhung duoc xac thuc
        return noi(tieuDe, iv, c.doFinal(banRo));
    }

    static GoiESP giaiMaESP(EspSA sa, byte[] goi) throws Exception {
        if (goi.length < 8 + 8 + 16 + 2) throw new GoiBiHuy("gói quá ngắn");
        ByteBuffer bb = ByteBuffer.wrap(goi);
        int spi = bb.getInt();
        long seq = bb.getInt() & 0xFFFFFFFFL;
        if (spi != sa.spi) throw new GoiBiHuy("không có SA nào có SPI = " + hex(spi));
        String loiPhatLai = sa.cuaSo.kiemTra(seq);              // kiem tra so bo truoc khi giai ma
        if (loiPhatLai != null) throw new GoiBiHuy(loiPhatLai);

        byte[] tieuDe = cat(goi, 0, 8);
        byte[] iv = cat(goi, 8, 8);
        byte[] banRo;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(sa.khoa, "AES"),
                   new GCMParameterSpec(128, noi(sa.salt, iv)));
            c.updateAAD(tieuDe);
            banRo = c.doFinal(goi, 16, goi.length - 16);
        } catch (AEADBadTagException e) {
            throw new GoiBiHuy("ICV sai, gói đã bị sửa trên đường truyền");
        }
        sa.cuaSo.capNhat(seq);                       // chi truot cua so SAU khi ICV dung

        int nextHeader = banRo[banRo.length - 1] & 0xFF;
        int doDaiDem = banRo[banRo.length - 2] & 0xFF;
        int doDaiDuLieu = banRo.length - 2 - doDaiDem;
        if (doDaiDuLieu < 0) throw new GoiBiHuy("độ dài đệm sai");
        for (int i = 0; i < doDaiDem; i++)
            if (banRo[doDaiDuLieu + i] != (byte) (i + 1)) throw new GoiBiHuy("byte đệm sai");

        GoiESP kq = new GoiESP();
        kq.spi = spi; kq.soThuTu = seq; kq.nextHeader = nextHeader;
        kq.duLieu = cat(banRo, 0, doDaiDuLieu);
        return kq;
    }

    // Cua so truot 64 goi (RFC 4303 muc 3.4.3)
    static class CuaSoChongPhatLai {
        static final int KICH_THUOC = 64;
        long lonNhat = 0;        // so thu tu lon nhat da nhan hop le
        long banDo = 0;          // bit i = 1 nghia la da nhan goi (lonNhat - i)

        String kiemTra(long seq) {
            if (seq == 0) return "số thứ tự 0 không hợp lệ";
            if (seq > lonNhat) return null;                                   // goi moi
            long lech = lonNhat - seq;
            if (lech >= KICH_THUOC) return "gói quá cũ (Seq " + seq + " nằm ngoài cửa sổ)";
            if ((banDo & (1L << lech)) != 0) return "PHÁT LẠI, Seq " + seq + " đã nhận rồi";
            return null;                                                      // goi den tre nhung chua nhan
        }

        void capNhat(long seq) {
            if (seq > lonNhat) {
                long dich = seq - lonNhat;
                banDo = (dich < KICH_THUOC) ? (banDo << dich) | 1L : 1L;
                lonNhat = seq;
            } else {
                banDo |= 1L << (lonNhat - seq);
            }
        }
    }
}
