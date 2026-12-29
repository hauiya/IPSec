/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/GUIForms/JFrame.java to edit this template
 */
package com.mycompany.ipsecdemo;

import static com.mycompany.ipsecdemo.IPSec.*;

import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Scanner;

/**
 * CLIENT = ben khoi tao (Initiator) cua IKEv2.
 * Nut 1: ket noi + IKE_SA_INIT + IKE_AUTH (tao duong ham).
 * Nut 2: gui du lieu qua duong ham bang goi ESP.
 * Nut 3, 4: dong vai ke tan cong (phat lai goi cu, sua goi).
 */
public class FormClient extends javax.swing.JFrame {

    private static final java.util.logging.Logger logger = java.util.logging.Logger.getLogger(FormClient.class.getName());

    /**
     * Creates new form FormClient
     */
    public FormClient() {
        initComponents();
    }

    @SuppressWarnings("unchecked")
    // <editor-fold defaultstate="collapsed" desc="Generated Code">//GEN-BEGIN:initComponents
    private void initComponents() {

        jLabel1 = new javax.swing.JLabel();
        txtdc = new javax.swing.JTextField();
        jLabel2 = new javax.swing.JLabel();
        txtps = new javax.swing.JTextField();
        jLabel3 = new javax.swing.JLabel();
        txtpsk = new javax.swing.JTextField();
        jLabel4 = new javax.swing.JLabel();
        txtid = new javax.swing.JTextField();
        jLabel5 = new javax.swing.JLabel();
        txttb = new javax.swing.JTextField();
        jButton1 = new javax.swing.JButton();
        jButton2 = new javax.swing.JButton();
        jButton3 = new javax.swing.JButton();
        jButton4 = new javax.swing.JButton();
        jButton5 = new javax.swing.JButton();
        jScrollPane1 = new javax.swing.JScrollPane();
        txtkq = new javax.swing.JTextArea();

        setDefaultCloseOperation(javax.swing.WindowConstants.EXIT_ON_CLOSE);
        setTitle("CLIENT (Initiator) - Demo IPSec: IKEv2 + ESP");

        jLabel1.setText("Địa chỉ server:");

        txtdc.setText("localhost");

        jLabel2.setText("Port:");

        txtps.setText("1234");

        jLabel3.setText("Khóa PSK:");

        txtpsk.setText("Bmtt-IPSec-2026-#K9q!vT");

        jLabel4.setText("Danh tính (IDi):");

        txtid.setText("client@hutech.vn");

        jLabel5.setText("Thông điệp:");

        txttb.setText("Xin chao server, day la du lieu bi mat");

        jButton1.setText("1. Kết nối + IKEv2");
        jButton1.addActionListener(this::btnKetNoi);

        jButton2.setText("2. Gửi gói ESP");
        jButton2.addActionListener(this::btnGuiESP);

        jButton3.setText("3. Phát lại gói cũ");
        jButton3.addActionListener(this::btnPhatLai);

        jButton4.setText("4. Gửi gói bị sửa");
        jButton4.addActionListener(this::btnSuaGoi);

        jButton5.setText("Đóng kết nối");
        jButton5.addActionListener(this::btnDong);

        txtkq.setEditable(false);
        txtkq.setColumns(118);
        txtkq.setFont(new java.awt.Font("Monospaced", 0, 12)); // NOI18N
        txtkq.setRows(26);
        jScrollPane1.setViewportView(txtkq);

        javax.swing.GroupLayout layout = new javax.swing.GroupLayout(getContentPane());
        getContentPane().setLayout(layout);
        layout.setHorizontalGroup(
            layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
            .addGroup(layout.createSequentialGroup()
                .addContainerGap()
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
                    .addComponent(jScrollPane1)
                    .addGroup(layout.createSequentialGroup()
                        .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
                            .addComponent(jLabel1)
                            .addComponent(jLabel2)
                            .addComponent(jLabel3)
                            .addComponent(jLabel4)
                            .addComponent(jLabel5))
                        .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                        .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
                            .addComponent(txtdc)
                            .addComponent(txtps)
                            .addComponent(txtpsk)
                            .addComponent(txtid)
                            .addComponent(txttb)))
                    .addGroup(layout.createSequentialGroup()
                        .addComponent(jButton1)
                        .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                        .addComponent(jButton2)
                        .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                        .addComponent(jButton3)
                        .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                        .addComponent(jButton4)
                        .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                        .addComponent(jButton5)
                        .addGap(0, 0, Short.MAX_VALUE)))
                .addContainerGap())
        );
        layout.setVerticalGroup(
            layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
            .addGroup(layout.createSequentialGroup()
                .addContainerGap()
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel1)
                    .addComponent(txtdc, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel2)
                    .addComponent(txtps, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel3)
                    .addComponent(txtpsk, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel4)
                    .addComponent(txtid, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel5)
                    .addComponent(txttb, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.UNRELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jButton1)
                    .addComponent(jButton2)
                    .addComponent(jButton3)
                    .addComponent(jButton4)
                    .addComponent(jButton5))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addComponent(jScrollPane1, javax.swing.GroupLayout.DEFAULT_SIZE, 430, Short.MAX_VALUE)
                .addContainerGap())
        );

        pack();
    }// </editor-fold>//GEN-END:initComponents

    // ===================== TRANG THAI CUA PHIEN =====================
    Socket s;
    Scanner sc;
    PrintWriter pw;
    EspSA saRa;          // SA chieu Client -> Server: dung de MA HOA goi gui di
    EspSA saVao;         // SA chieu Server -> Client: dung de GIAI MA goi nhan ve
    byte[] goiCu;        // goi ESP vua gui, giu lai de minh hoa tan cong phat lai

    static final String MANG_TRONG = "IPv4 src=10.0.1.5 dst=10.0.2.7 proto=TCP | ";

    void log(String dong) {
        java.awt.EventQueue.invokeLater(() -> txtkq.append(dong + "\n"));
    }

    void guiDong(String tinNhan) {
        pw.println(tinNhan);
        pw.flush();
    }

    interface ViecMang { void chay() throws Exception; }

    // Cong viec mang chay o luong rieng de cua so khong bi do khi cho mang
    void chayNen(ViecMang viec) {
        new Thread(() -> {
            try { viec.chay(); }
            catch (Exception ex) { log("LỖI: " + ex); }
        }).start();
    }

    // ===================== NUT 1: KET NOI + IKEv2 =====================
    synchronized void ketNoiVaIKE() throws Exception {
        if (s != null) { log("Đã kết nối rồi. Bấm 'Đóng kết nối' trước khi kết nối lại."); return; }
        String psk = txtpsk.getText();
        String idi = "IDi=" + txtid.getText().trim();

        s = new Socket(txtdc.getText().trim(), Integer.parseInt(txtps.getText().trim()));
        sc = new Scanner(s.getInputStream(), StandardCharsets.UTF_8);
        pw = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8));
        log("Đã kết nối tới " + s.getRemoteSocketAddress());

        // ---------- BUOC 1: gui IKE_SA_INIT (de xuat thuat toan + KEi + Ni) ----------
        log("\n===== GIAI ĐOẠN 1: IKE_SA_INIT (chưa mã hóa) =====");
        byte[] spiI = ngauNhien(8);
        KeyPair dh = taoKhoaDH();                     // chon so bi mat i
        byte[] kei = khoaCongKhai(dh);                // KEi = g^i mod p
        byte[] ni = ngauNhien(LEN_NONCE);
        String msg1 = "IKE_SA_INIT|REQ|SPIi=" + hex(spiI) + "|SPIr=0000000000000000"
                + "|SAi1=" + DE_XUAT_IKE + "|KEi=" + b64(kei) + "|Ni=" + b64(ni);
        guiDong(msg1);
        log("[B1] --> IKE_SA_INIT: HDR, SAi1, KEi, Ni");
        log("     SPIi = " + hex(spiI));
        log("     SAi1 = " + DE_XUAT_IKE);
        log("     KEi  = g^i mod p = " + ngan(kei));
        log("     Ni   = " + ngan(ni));

        // ---------- BUOC 2: nhan IKE_SA_INIT tu server ----------
        String msg2 = sc.nextLine();
        if (lay(msg2, "NOTIFY", "|") != null) {
            log("[B2] <-- Server từ chối: " + lay(msg2, "NOTIFY", "|"));
            dong();
            return;
        }
        byte[] spiR = tuHex(lay(msg2, "SPIr", "|"));
        byte[] ker = tuB64(lay(msg2, "KEr", "|"));
        byte[] nr = tuB64(lay(msg2, "Nr", "|"));
        log("[B2] <-- IKE_SA_INIT: HDR, SAr1, KEr, Nr");
        log("     SPIr = " + hex(spiR));
        log("     SAr1 = " + lay(msg2, "SAr1", "|") + " (server đã chọn)");
        log("     KEr  = g^r mod p = " + ngan(ker));
        log("     Nr   = " + ngan(nr));

        // ---------- BUOC 3: moi ben TU TINH khoa, khong gui khoa qua mang ----------
        byte[] gir = tinhBiMatChung(dh, ker);         // g^ir = (g^r)^i mod p
        byte[] skeyseed = prf(noi(ni, nr), gir);
        byte[] km = prfPlus(skeyseed, noi(ni, nr, spiI, spiR), LEN_SK_D + 2 * LEN_SK_E + 2 * LEN_SK_P);
        byte[] skD = cat(km, 0, 32);
        byte[] skEi = cat(km, 32, 36);
        byte[] skEr = cat(km, 68, 36);
        byte[] skPi = cat(km, 104, 32);
        byte[] skPr = cat(km, 136, 32);
        log("[B3] Tự tính khóa (không gửi qua mạng):");
        log("     g^ir     = " + ngan(gir));
        log("     SKEYSEED = prf(Ni | Nr, g^ir) = " + ngan(skeyseed));
        log("     prf+(SKEYSEED, Ni | Nr | SPIi | SPIr) -> SK_d, SK_ei, SK_er, SK_pi, SK_pr");
        log("     SK_d  = " + ngan(skD));
        log("     SK_ei = " + ngan(skEi) + "   SK_er = " + ngan(skEr));
        log("     (SK_ai, SK_ar dài 0 byte vì AES-GCM đã tự xác thực)");

        // ---------- BUOC 4: gui IKE_AUTH (da ma hoa bang SK_ei) ----------
        log("\n===== GIAI ĐOẠN 2: IKE_AUTH (mã hóa bằng SK_ei / SK_er) =====");
        byte[] authI = tinhAuth(psk, noi(utf8(msg1), nr, prf(skPi, utf8(idi))));
        int spiEspI = spiNgauNhien();                 // SPI ma client muon nhan goi ESP
        String noiDung3 = idi + ";AUTH=" + b64(authI) + ";SAi2=" + DE_XUAT_ESP + ",SPI=" + hex(spiEspI)
                + ";TSi=10.0.1.0/24;TSr=10.0.2.0/24";
        String hdr3 = "IKE_AUTH|REQ|SPIi=" + hex(spiI) + "|SPIr=" + hex(spiR) + "|MID=1";
        byte[] sk3 = maHoaSK(skEi, utf8(hdr3), utf8(noiDung3));
        guiDong(hdr3 + "|SK=" + b64(sk3));
        log("[B4] --> IKE_AUTH: HDR, SK{IDi, AUTH, SAi2, TSi, TSr}");
        log("     " + idi + ", TSi=10.0.1.0/24, TSr=10.0.2.0/24, SPI ESP muốn nhận = " + hex(spiEspI));
        log("     AUTH = prf(prf(PSK, \"Key Pad for IKEv2\"), msg1 | Nr | prf(SK_pi, IDi))");
        log("          = " + ngan(authI));
        log("     SK (đã mã hóa AES-GCM) = " + ngan(sk3));

        // ---------- BUOC 5: nhan IKE_AUTH, kiem tra AUTH cua server ----------
        String msg4 = sc.nextLine();
        String hdr4 = msg4.substring(0, msg4.indexOf("|SK="));
        String noiDung4 = chuoi(giaiMaSK(skEr, utf8(hdr4), tuB64(lay(msg4, "SK", "|"))));
        log("[B5] <-- IKE_AUTH: HDR, SK{IDr, AUTH, SAr2, TSi, TSr}");
        if (lay(noiDung4, "NOTIFY", ";") != null) {
            log("     Server báo: " + lay(noiDung4, "NOTIFY", ";") + " -> PSK hai bên không khớp, hủy kết nối");
            dong();
            return;
        }
        String idr = "IDr=" + lay(noiDung4, "IDr", ";");
        byte[] authR = tuB64(lay(noiDung4, "AUTH", ";"));
        byte[] authRMongDoi = tinhAuth(psk, noi(utf8(msg2), ni, prf(skPr, utf8(idr))));
        if (!bangNhau(authR, authRMongDoi)) {
            log("     AUTH của server SAI -> có thể là kẻ giả mạo, hủy kết nối");
            dong();
            return;
        }
        int spiEspR = Integer.parseUnsignedInt(lay(lay(noiDung4, "SAr2", ";"), "SPI", ","), 16);
        log("     " + idr + ", AUTH của server ĐÚNG -> đã xác thực server");
        log("     SPI ESP server muốn nhận = " + hex(spiEspR));

        // ---------- BUOC 6: tao CHILD_SA (cap khoa ESP) ----------
        byte[] keymat = prfPlus(skD, noi(ni, nr), 2 * LEN_SK_E);
        saRa = new EspSA("Client->Server", spiEspR, cat(keymat, 0, 32), cat(keymat, 32, 4));
        saVao = new EspSA("Server->Client", spiEspI, cat(keymat, 36, 32), cat(keymat, 68, 4));
        log("[B6] Tạo CHILD_SA: KEYMAT = prf+(SK_d, Ni | Nr)");
        log("     SA ra  (Client->Server): SPI=" + hex(saRa.spi) + ", khóa=" + ngan(saRa.khoa));
        log("     SA vào (Server->Client): SPI=" + hex(saVao.spi) + ", khóa=" + ngan(saVao.khoa));
        log("\n===== ĐƯỜNG HẦM IPSec ĐÃ SẴN SÀNG. Bấm '2. Gửi gói ESP' =====");
    }

    // ===================== NUT 2: GUI GOI ESP =====================
    synchronized void guiESP() throws Exception {
        if (saRa == null) { log("Chưa có đường hầm. Bấm '1. Kết nối + IKEv2' trước."); return; }
        String goiTrong = MANG_TRONG + txttb.getText();
        byte[] goi = maHoaESP(saRa, 4, utf8(goiTrong));   // Next Header = 4: ben trong la goi IPv4 (tunnel mode)
        goiCu = goi;
        log("\n[ESP] --> Gói IP bên trong (tunnel mode): " + goiTrong);
        log("      SPI=" + hex(saRa.spi) + "  Seq=" + saRa.soThuTu + "  IV=" + hex(cat(goi, 8, 8)));
        log("      Gói ESP trên đường truyền: " + ngan(goi));
        guiVaNhan(goi);
    }

    // ===================== NUT 3: TAN CONG PHAT LAI =====================
    synchronized void phatLai() throws Exception {
        if (goiCu == null) { log("Chưa có gói nào để phát lại. Gửi một gói ESP trước."); return; }
        long seq = ByteBuffer.wrap(goiCu, 4, 4).getInt() & 0xFFFFFFFFL;
        log("\n[TẤN CÔNG] Kẻ gian bắt được gói Seq=" + seq + " và gửi lại y nguyên");
        guiVaNhan(goiCu);
    }

    // ===================== NUT 4: TAN CONG SUA GOI =====================
    synchronized void suaGoi() throws Exception {
        if (saRa == null) { log("Chưa có đường hầm. Bấm '1. Kết nối + IKEv2' trước."); return; }
        byte[] goi = maHoaESP(saRa, 4, utf8(MANG_TRONG + txttb.getText()));
        goi[16] ^= 0x01;                               // lat 1 bit dau tien cua ban ma
        log("\n[TẤN CÔNG] Kẻ gian lật 1 bit trong bản mã của gói Seq=" + saRa.soThuTu);
        guiVaNhan(goi);
    }

    void guiVaNhan(byte[] goi) throws Exception {
        guiDong("ESP|" + b64(goi));
        String traLoi = sc.nextLine();
        if (traLoi.startsWith("ESP|")) {
            GoiESP r = giaiMaESP(saVao, tuB64(traLoi.substring(4)));
            log("[ESP] <-- Trả lời từ server (SPI=" + hex(r.spi) + ", Seq=" + r.soThuTu + "): " + chuoi(r.duLieu));
        } else {
            log("[ESP] <-- " + traLoi.substring(traLoi.indexOf('|') + 1));
        }
    }

    // ===================== NUT 5: DONG KET NOI =====================
    synchronized void dong() {
        try {
            if (pw != null) guiDong("CLOSE");
            if (sc != null) sc.close();
            if (pw != null) pw.close();
            if (s != null) s.close();
        } catch (Exception ex) {
            log("LỖI khi đóng: " + ex);
        }
        s = null; sc = null; pw = null;
        saRa = null; saVao = null; goiCu = null;
        log("Đã đóng kết nối.");
    }

    private void btnKetNoi(java.awt.event.ActionEvent evt) {//GEN-FIRST:event_btnKetNoi
        chayNen(this::ketNoiVaIKE);
    }//GEN-LAST:event_btnKetNoi

    private void btnGuiESP(java.awt.event.ActionEvent evt) {//GEN-FIRST:event_btnGuiESP
        chayNen(this::guiESP);
    }//GEN-LAST:event_btnGuiESP

    private void btnPhatLai(java.awt.event.ActionEvent evt) {//GEN-FIRST:event_btnPhatLai
        chayNen(this::phatLai);
    }//GEN-LAST:event_btnPhatLai

    private void btnSuaGoi(java.awt.event.ActionEvent evt) {//GEN-FIRST:event_btnSuaGoi
        chayNen(this::suaGoi);
    }//GEN-LAST:event_btnSuaGoi

    private void btnDong(java.awt.event.ActionEvent evt) {//GEN-FIRST:event_btnDong
        chayNen(this::dong);
    }//GEN-LAST:event_btnDong

    /**
     * @param args the command line arguments
     */
    public static void main(String args[]) {
        /* Set the Nimbus look and feel */
        //<editor-fold defaultstate="collapsed" desc=" Look and feel setting code (optional) ">
        /* If Nimbus (introduced in Java SE 6) is not available, stay with the default look and feel.
         * For details see http://download.oracle.com/javase/tutorial/uiswing/lookandfeel/plaf.html
         */
        try {
            for (javax.swing.UIManager.LookAndFeelInfo info : javax.swing.UIManager.getInstalledLookAndFeels()) {
                if ("Nimbus".equals(info.getName())) {
                    javax.swing.UIManager.setLookAndFeel(info.getClassName());
                    break;
                }
            }
        } catch (ReflectiveOperationException | javax.swing.UnsupportedLookAndFeelException ex) {
            logger.log(java.util.logging.Level.SEVERE, null, ex);
        }
        //</editor-fold>

        /* Create and display the form */
        java.awt.EventQueue.invokeLater(() -> new FormClient().setVisible(true));
    }

    // Variables declaration - do not modify//GEN-BEGIN:variables
    private javax.swing.JButton jButton1;
    private javax.swing.JButton jButton2;
    private javax.swing.JButton jButton3;
    private javax.swing.JButton jButton4;
    private javax.swing.JButton jButton5;
    private javax.swing.JLabel jLabel1;
    private javax.swing.JLabel jLabel2;
    private javax.swing.JLabel jLabel3;
    private javax.swing.JLabel jLabel4;
    private javax.swing.JLabel jLabel5;
    private javax.swing.JScrollPane jScrollPane1;
    private javax.swing.JTextField txtdc;
    private javax.swing.JTextField txtid;
    private javax.swing.JTextArea txtkq;
    private javax.swing.JTextField txtps;
    private javax.swing.JTextField txtpsk;
    private javax.swing.JTextField txttb;
    // End of variables declaration//GEN-END:variables
}
