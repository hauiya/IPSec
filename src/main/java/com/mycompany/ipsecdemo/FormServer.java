/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/GUIForms/JFrame.java to edit this template
 */
package com.mycompany.ipsecdemo;

import static com.mycompany.ipsecdemo.IPSec.*;

import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Scanner;

/**
 * SERVER = ben tra loi (Responder) cua IKEv2.
 * Cho client ket noi, tra loi IKE_SA_INIT va IKE_AUTH, roi nhan cac goi ESP.
 */
public class FormServer extends javax.swing.JFrame {

    private static final java.util.logging.Logger logger = java.util.logging.Logger.getLogger(FormServer.class.getName());

    /**
     * Creates new form FormServer
     */
    public FormServer() {
        initComponents();
    }

    @SuppressWarnings("unchecked")
    // <editor-fold defaultstate="collapsed" desc="Generated Code">//GEN-BEGIN:initComponents
    private void initComponents() {

        jLabel1 = new javax.swing.JLabel();
        txtps = new javax.swing.JTextField();
        jLabel2 = new javax.swing.JLabel();
        txtpsk = new javax.swing.JTextField();
        jLabel3 = new javax.swing.JLabel();
        txtid = new javax.swing.JTextField();
        jButton1 = new javax.swing.JButton();
        jScrollPane1 = new javax.swing.JScrollPane();
        txtkq = new javax.swing.JTextArea();

        setDefaultCloseOperation(javax.swing.WindowConstants.EXIT_ON_CLOSE);
        setTitle("SERVER (Responder) - Demo IPSec: IKEv2 + ESP");

        jLabel1.setText("Port:");

        txtps.setText("1234");

        jLabel2.setText("Khóa PSK:");

        txtpsk.setText("Bmtt-IPSec-2026-#K9q!vT");

        jLabel3.setText("Danh tính (IDr):");

        txtid.setText("server@hutech.vn");

        jButton1.setText("Mở server và chờ");
        jButton1.addActionListener(this::btnMoServer);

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
                            .addComponent(jLabel3))
                        .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                        .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
                            .addComponent(txtps)
                            .addComponent(txtpsk)
                            .addComponent(txtid)))
                    .addGroup(layout.createSequentialGroup()
                        .addComponent(jButton1)
                        .addGap(0, 0, Short.MAX_VALUE)))
                .addContainerGap())
        );
        layout.setVerticalGroup(
            layout.createParallelGroup(javax.swing.GroupLayout.Alignment.LEADING)
            .addGroup(layout.createSequentialGroup()
                .addContainerGap()
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel1)
                    .addComponent(txtps, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel2)
                    .addComponent(txtpsk, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jLabel3)
                    .addComponent(txtid, javax.swing.GroupLayout.PREFERRED_SIZE, javax.swing.GroupLayout.DEFAULT_SIZE, javax.swing.GroupLayout.PREFERRED_SIZE))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.UNRELATED)
                .addGroup(layout.createParallelGroup(javax.swing.GroupLayout.Alignment.BASELINE)
                    .addComponent(jButton1))
                .addPreferredGap(javax.swing.LayoutStyle.ComponentPlacement.RELATED)
                .addComponent(jScrollPane1, javax.swing.GroupLayout.DEFAULT_SIZE, 430, Short.MAX_VALUE)
                .addContainerGap())
        );

        pack();
    }// </editor-fold>//GEN-END:initComponents

    void log(String dong) {
        java.awt.EventQueue.invokeLater(() -> txtkq.append(dong + "\n"));
    }

    // ===================== CHAY SERVER =====================
    void chayServer() throws Exception {
        int port = Integer.parseInt(txtps.getText().trim());
        String psk = txtpsk.getText();
        String idr = "IDr=" + txtid.getText().trim();

        ServerSocket ss = new ServerSocket(port);
        log("Server đang chờ ở port " + port + " ...");
        Socket s = ss.accept();
        Scanner sc = new Scanner(s.getInputStream(), StandardCharsets.UTF_8);
        PrintWriter pw = new PrintWriter(new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8));
        log("Client kết nối từ " + s.getRemoteSocketAddress());

        try {
            // ---------- BUOC 1: nhan IKE_SA_INIT ----------
            String msg1 = sc.nextLine();
            log("\n===== GIAI ĐOẠN 1: IKE_SA_INIT (chưa mã hóa) =====");
            log("[B1] <-- IKE_SA_INIT: HDR, SAi1, KEi, Ni");
            String sai1 = lay(msg1, "SAi1", "|");
            log("     SAi1 = " + sai1);
            if (!DE_XUAT_IKE.equals(sai1)) {
                pw.println("IKE_SA_INIT|RESP|NOTIFY=NO_PROPOSAL_CHOSEN");
                pw.flush();
                log("     Không hỗ trợ bộ thuật toán này -> gửi NO_PROPOSAL_CHOSEN");
                return;
            }
            byte[] spiI = tuHex(lay(msg1, "SPIi", "|"));
            byte[] kei = tuB64(lay(msg1, "KEi", "|"));
            byte[] ni = tuB64(lay(msg1, "Ni", "|"));
            log("     SPIi = " + hex(spiI));
            log("     KEi  = " + ngan(kei));
            log("     Ni   = " + ngan(ni));

            // ---------- BUOC 2: tra loi IKE_SA_INIT ----------
            byte[] spiR = ngauNhien(8);
            KeyPair dh = taoKhoaDH();                     // chon so bi mat r
            byte[] ker = khoaCongKhai(dh);                // KEr = g^r mod p
            byte[] nr = ngauNhien(LEN_NONCE);
            String msg2 = "IKE_SA_INIT|RESP|SPIi=" + hex(spiI) + "|SPIr=" + hex(spiR)
                    + "|SAr1=" + DE_XUAT_IKE + "|KEr=" + b64(ker) + "|Nr=" + b64(nr);
            pw.println(msg2);
            pw.flush();
            log("[B2] --> IKE_SA_INIT: HDR, SAr1, KEr, Nr");
            log("     SPIr = " + hex(spiR));
            log("     KEr  = g^r mod p = " + ngan(ker));
            log("     Nr   = " + ngan(nr));

            // ---------- BUOC 3: tu tinh khoa ----------
            byte[] gir = tinhBiMatChung(dh, kei);         // g^ir = (g^i)^r mod p
            byte[] skeyseed = prf(noi(ni, nr), gir);
            byte[] km = prfPlus(skeyseed, noi(ni, nr, spiI, spiR), LEN_SK_D + 2 * LEN_SK_E + 2 * LEN_SK_P);
            byte[] skD = cat(km, 0, 32);
            byte[] skEi = cat(km, 32, 36);
            byte[] skEr = cat(km, 68, 36);
            byte[] skPi = cat(km, 104, 32);
            byte[] skPr = cat(km, 136, 32);
            log("[B3] Tự tính khóa (không gửi qua mạng):");
            log("     g^ir     = " + ngan(gir) + "  <- trùng với client");
            log("     SKEYSEED = " + ngan(skeyseed));
            log("     SK_d  = " + ngan(skD));
            log("     SK_ei = " + ngan(skEi) + "   SK_er = " + ngan(skEr));

            // ---------- BUOC 4: nhan IKE_AUTH, kiem tra AUTH cua client ----------
            String msg3 = sc.nextLine();
            String hdr3 = msg3.substring(0, msg3.indexOf("|SK="));
            String noiDung3 = chuoi(giaiMaSK(skEi, utf8(hdr3), tuB64(lay(msg3, "SK", "|"))));
            log("\n===== GIAI ĐOẠN 2: IKE_AUTH (mã hóa bằng SK_ei / SK_er) =====");
            log("[B4] <-- IKE_AUTH: HDR, SK{IDi, AUTH, SAi2, TSi, TSr}");
            String idi = "IDi=" + lay(noiDung3, "IDi", ";");
            byte[] authI = tuB64(lay(noiDung3, "AUTH", ";"));
            byte[] authIMongDoi = tinhAuth(psk, noi(utf8(msg1), nr, prf(skPi, utf8(idi))));
            String hdr4 = "IKE_AUTH|RESP|SPIi=" + hex(spiI) + "|SPIr=" + hex(spiR) + "|MID=1";
            log("     " + idi);
            log("     AUTH nhận    = " + ngan(authI));
            log("     AUTH tự tính = " + ngan(authIMongDoi));
            if (!bangNhau(authI, authIMongDoi)) {
                log("     AUTH SAI -> client không biết đúng PSK, gửi AUTHENTICATION_FAILED");
                byte[] sk = maHoaSK(skEr, utf8(hdr4), utf8("NOTIFY=AUTHENTICATION_FAILED"));
                pw.println(hdr4 + "|SK=" + b64(sk));
                pw.flush();
                return;
            }
            log("     AUTH ĐÚNG -> đã xác thực client");

            // ---------- BUOC 5: tra loi IKE_AUTH ----------
            int spiEspI = Integer.parseUnsignedInt(lay(lay(noiDung3, "SAi2", ";"), "SPI", ","), 16);
            int spiEspR = spiNgauNhien();                 // SPI ma server muon nhan goi ESP
            byte[] authR = tinhAuth(psk, noi(utf8(msg2), ni, prf(skPr, utf8(idr))));
            String noiDung4 = idr + ";AUTH=" + b64(authR) + ";SAr2=" + DE_XUAT_ESP + ",SPI=" + hex(spiEspR)
                    + ";TSi=10.0.1.0/24;TSr=10.0.2.0/24";
            byte[] sk4 = maHoaSK(skEr, utf8(hdr4), utf8(noiDung4));
            pw.println(hdr4 + "|SK=" + b64(sk4));
            pw.flush();
            log("[B5] --> IKE_AUTH: HDR, SK{IDr, AUTH, SAr2, TSi, TSr}");
            log("     " + idr + ", SPI ESP muốn nhận = " + hex(spiEspR));
            log("     AUTH = prf(prf(PSK, \"Key Pad for IKEv2\"), msg2 | Ni | prf(SK_pr, IDr)) = " + ngan(authR));

            // ---------- BUOC 6: tao CHILD_SA ----------
            byte[] keymat = prfPlus(skD, noi(ni, nr), 2 * LEN_SK_E);
            EspSA saVao = new EspSA("Client->Server", spiEspR, cat(keymat, 0, 32), cat(keymat, 32, 4));
            EspSA saRa = new EspSA("Server->Client", spiEspI, cat(keymat, 36, 32), cat(keymat, 68, 4));
            log("[B6] Tạo CHILD_SA: KEYMAT = prf+(SK_d, Ni | Nr)");
            log("     SA vào (Client->Server): SPI=" + hex(saVao.spi) + ", khóa=" + ngan(saVao.khoa));
            log("     SA ra  (Server->Client): SPI=" + hex(saRa.spi) + ", khóa=" + ngan(saRa.khoa));
            log("\n===== ĐƯỜNG HẦM IPSec ĐÃ SẴN SÀNG, chờ gói ESP =====");

            // ---------- BUOC 7: nhan va tra loi cac goi ESP ----------
            while (sc.hasNextLine()) {
                String dong = sc.nextLine();
                if (dong.equals("CLOSE")) {
                    log("\nClient đóng kết nối.");
                    break;
                }
                if (!dong.startsWith("ESP|")) continue;
                byte[] goi = tuB64(dong.substring(4));
                try {
                    GoiESP r = giaiMaESP(saVao, goi);
                    String goiTrong = chuoi(r.duLieu);
                    log("\n[ESP] <-- SPI=" + hex(r.spi) + "  Seq=" + r.soThuTu + "  NextHeader=" + r.nextHeader
                            + " (4 = gói IPv4 bên trong)");
                    log("      ICV đúng, Seq hợp lệ -> giải mã: " + goiTrong);
                    String duLieu = goiTrong.substring(goiTrong.indexOf("| ") + 2);
                    String traLoi = "IPv4 src=10.0.2.7 dst=10.0.1.5 proto=TCP | Server đã nhận: " + duLieu;
                    byte[] goiTraLoi = maHoaESP(saRa, 4, utf8(traLoi));
                    pw.println("ESP|" + b64(goiTraLoi));
                    pw.flush();
                    log("[ESP] --> Trả lời bằng SA ra, Seq=" + saRa.soThuTu);
                } catch (GoiBiHuy ex) {
                    log("\n[ESP] HỦY GÓI: " + ex.getMessage());
                    pw.println("DROP|Server hủy gói: " + ex.getMessage()
                            + " (IPSec thật sẽ hủy im lặng, không báo lại)");
                    pw.flush();
                }
            }
        } finally {
            pw.close();
            sc.close();
            s.close();
            ss.close();
            log("Server đã đóng. Bấm 'Mở server và chờ' để chạy lại.");
        }
    }

    private void btnMoServer(java.awt.event.ActionEvent evt) {//GEN-FIRST:event_btnMoServer
        this.jButton1.setEnabled(false);
        new Thread(() -> {
            try { chayServer(); }
            catch (Exception ex) { log("LỖI: " + ex); }
            finally { java.awt.EventQueue.invokeLater(() -> this.jButton1.setEnabled(true)); }
        }).start();
    }//GEN-LAST:event_btnMoServer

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
        java.awt.EventQueue.invokeLater(() -> new FormServer().setVisible(true));
    }

    // Variables declaration - do not modify//GEN-BEGIN:variables
    private javax.swing.JButton jButton1;
    private javax.swing.JLabel jLabel1;
    private javax.swing.JLabel jLabel2;
    private javax.swing.JLabel jLabel3;
    private javax.swing.JScrollPane jScrollPane1;
    private javax.swing.JTextField txtid;
    private javax.swing.JTextArea txtkq;
    private javax.swing.JTextField txtps;
    private javax.swing.JTextField txtpsk;
    // End of variables declaration//GEN-END:variables
}
