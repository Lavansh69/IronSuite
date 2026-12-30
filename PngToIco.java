import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.io.*;

public class PngToIco {
    public static void main(String[] args) throws Exception {
        BufferedImage src = ImageIO.read(new File(args[0]));
        
        int[] sizes = {256, 48, 32, 16};
        ByteArrayOutputStream[] images = new ByteArrayOutputStream[sizes.length];
        
        for (int i = 0; i < sizes.length; i++) {
            BufferedImage resized = new BufferedImage(sizes[i], sizes[i], BufferedImage.TYPE_INT_ARGB);
            Graphics2D g = resized.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.drawImage(src, 0, 0, sizes[i], sizes[i], null);
            g.dispose();
            
            images[i] = new ByteArrayOutputStream();
            ImageIO.write(resized, "png", images[i]);
        }
        
        try (FileOutputStream fos = new FileOutputStream(args[1])) {
            // ICO header: reserved(2) + type(2) + count(2)
            writeShort(fos, 0);
            writeShort(fos, 1); // ICO type
            writeShort(fos, sizes.length);
            
            // Calculate offset to first image data
            int offset = 6 + (sizes.length * 16); // header + entries
            
            // Directory entries
            for (int i = 0; i < sizes.length; i++) {
                int sz = sizes[i] >= 256 ? 0 : sizes[i]; // 256 is stored as 0
                fos.write(sz);     // width
                fos.write(sz);     // height
                fos.write(0);      // color palette
                fos.write(0);      // reserved
                writeShort(fos, 1);  // color planes
                writeShort(fos, 32); // bits per pixel
                writeInt(fos, images[i].size()); // size of image data
                writeInt(fos, offset);           // offset to data
                offset += images[i].size();
            }
            
            // Image data
            for (ByteArrayOutputStream img : images) {
                fos.write(img.toByteArray());
            }
        }
        
        System.out.println("ICO created: " + args[1]);
    }
    
    static void writeShort(OutputStream os, int v) throws IOException {
        os.write(v & 0xFF);
        os.write((v >> 8) & 0xFF);
    }
    
    static void writeInt(OutputStream os, int v) throws IOException {
        os.write(v & 0xFF);
        os.write((v >> 8) & 0xFF);
        os.write((v >> 16) & 0xFF);
        os.write((v >> 24) & 0xFF);
    }
}
