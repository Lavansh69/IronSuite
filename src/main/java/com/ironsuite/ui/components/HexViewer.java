package com.ironsuite.ui.components;

import com.ironsuite.ui.Theme;

import javax.swing.*;
import java.awt.*;

/**
 * Hex dump viewer component.
 * <p>
 * Displays binary data in a classic three-column hex-dump layout:
 * {@code offset | hex bytes | ASCII representation}.
 * </p>
 */
public class HexViewer extends JPanel {

    private final JTextArea hexArea;

    public HexViewer() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        hexArea = new JTextArea();
        hexArea.setEditable(false);
        hexArea.setFont(Theme.getMonoFont(12));
        hexArea.setBackground(Theme.BG_PANEL);
        hexArea.setForeground(Theme.TEXT_PRIMARY);
        hexArea.setCaretColor(Theme.HIGHLIGHT);
        hexArea.setSelectionColor(new Color(Theme.HIGHLIGHT.getRed(),
                Theme.HIGHLIGHT.getGreen(), Theme.HIGHLIGHT.getBlue(), 80));
        hexArea.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        JScrollPane sp = Theme.createStyledScrollPane(hexArea);
        add(sp, BorderLayout.CENTER);

        // Show empty state
        setData(new byte[0]);
    }

    /**
     * Formats and displays the given byte array as a hex dump.
     *
     * @param data byte array to display
     */
    public void setData(byte[] data) {
        if (data == null || data.length == 0) {
            hexArea.setText("  (no data)");
            return;
        }

        StringBuilder sb = new StringBuilder();
        // Header
        sb.append(String.format("  %-10s", "Offset"));
        for (int i = 0; i < 16; i++) {
            sb.append(String.format("%02X ", i));
            if (i == 7) sb.append(" ");
        }
        sb.append("  ASCII\n");
        sb.append("  ").append("─".repeat(10));
        sb.append("─".repeat(50));
        sb.append("──────────────────\n");

        for (int offset = 0; offset < data.length; offset += 16) {
            // Offset column
            sb.append(String.format("  %08X  ", offset));

            // Hex bytes
            StringBuilder ascii = new StringBuilder();
            for (int i = 0; i < 16; i++) {
                if (offset + i < data.length) {
                    byte b = data[offset + i];
                    sb.append(String.format("%02X ", b & 0xFF));
                    ascii.append(isPrintable(b) ? (char) b : '.');
                } else {
                    sb.append("   ");
                    ascii.append(' ');
                }
                if (i == 7) sb.append(" ");
            }

            // ASCII column
            sb.append(" │ ").append(ascii).append('\n');
        }
        hexArea.setText(sb.toString());
        hexArea.setCaretPosition(0);
    }

    /**
     * Convenience method to display a String as hex.
     *
     * @param text the text to convert and display
     */
    public void setData(String text) {
        setData(text == null ? new byte[0] : text.getBytes());
    }

    private static boolean isPrintable(byte b) {
        return b >= 0x20 && b < 0x7F;
    }
}
