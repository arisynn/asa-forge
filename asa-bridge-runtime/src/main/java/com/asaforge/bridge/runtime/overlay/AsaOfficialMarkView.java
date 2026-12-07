/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime.overlay;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.view.View;

/**
 * Renders the official Asa Forge AF monogram vector directly via Android Path/Canvas
 * (identical geometry to ic_asa_forge_mark.xml, requiring zero host APK drawable resources).
 */
public final class AsaOfficialMarkView extends View {
    private static final float VIEWPORT_W = 1048.0f;
    private static final float VIEWPORT_H = 674.0f;
    private static final float OFFSET_X = -108.0f;
    private static final float OFFSET_Y = -288.0f;

    private static final int COLOR_PRIMARY = Color.parseColor("#8D38FC");
    private static final int COLOR_SECONDARY = Color.parseColor("#DDBCFC");
    private static final int COLOR_BADGE_BG = Color.parseColor("#EB0E0B1C");
    private static final int COLOR_RING_NORMAL = Color.parseColor("#998D38FC");
    private static final int COLOR_RING_SAFEMODE = Color.parseColor("#F59E0B");

    private static final String PATH_LETTER_A =
        "M 157.66,914.75 C 163.64,906.92 209.38,847.94 229.45,822.17 C 237.73,811.55 251.25,794.14 259.50,783.50 " +
        "C 267.75,772.86 287.62,747.36 303.65,726.83 C 319.68,706.30 344.39,674.65 358.54,656.50 " +
        "C 389.95,616.24 398.45,605.86 419.97,581.50 C 446.46,551.50 488.09,511.49 522.06,483.39 " +
        "C 530.08,476.76 532.31,474.26 527.25,477.57 C 525.74,478.57 515.62,485.14 504.78,492.19 " +
        "C 469.79,514.93 440.05,536.52 406.16,563.78 C 394.97,572.78 385.65,579.99 385.46,579.79 " +
        "C 385.26,579.60 390.82,571.98 397.80,562.87 C 453.98,489.60 493.71,440.22 559.00,362.51 " +
        "C 571.38,347.79 582.00,335.12 582.61,334.37 C 583.54,333.22 607.46,333.02 731.11,333.13 " +
        "C 823.78,333.21 876.09,333.59 872.00,334.16 C 792.87,345.18 744.64,358.61 696.57,383.00 " +
        "C 631.50,416.02 584.16,468.61 567.40,526.50 C 563.36,540.42 563.12,563.46 566.89,574.50 " +
        "C 573.54,593.98 587.04,611.52 608.23,628.20 C 614.37,633.04 617.34,637.01 642.41,674.00 " +
        "C 679.05,728.03 755.42,837.90 780.42,872.53 C 784.78,878.56 792.11,888.79 796.72,895.25 " +
        "C 801.33,901.71 805.56,907.00 806.11,907.00 C 806.66,907.00 806.84,907.45 806.50,908.00 " +
        "C 806.16,908.55 806.29,909.00 806.80,909.00 C 807.64,909.00 815.00,919.30 815.00,920.48 " +
        "C 815.00,920.77 780.38,921.00 738.07,921.00 L 661.14,921.00 654.72,910.25 " +
        "C 651.19,904.34 639.17,884.42 628.02,866.00 C 616.86,847.58 602.82,824.29 596.81,814.25 " +
        "L 585.90,796.00 500.25,796.00 C 444.50,796.00 414.94,795.66 415.58,795.02 " +
        "C 416.11,794.49 422.17,791.52 429.03,788.43 C 485.87,762.82 538.38,748.38 609.00,738.92 " +
        "L 630.50,736.04 602.00,736.44 C 559.99,737.04 527.05,741.49 486.00,752.13 " +
        "C 408.45,772.23 346.37,806.41 306.76,850.82 C 298.11,860.52 297.25,862.26 302.75,858.92 " +
        "C 323.16,846.55 358.00,827.31 358.00,828.41 C 358.00,829.18 351.03,841.71 334.13,871.31 " +
        "C 326.53,884.61 317.05,901.24 313.07,908.25 L 305.82,921.00 229.35,921.00 L 152.88,921.00 157.66,914.75 Z " +
        "M 433.00,715.02 C 473.92,709.83 518.38,707.47 559.30,708.32 L 587.10,708.90 586.43,706.70 " +
        "C 585.15,702.49 517.20,573.97 515.05,571.70 C 514.27,570.87 497.41,594.09 449.81,661.50 " +
        "C 447.87,664.25 438.35,677.71 428.64,691.41 C 418.94,705.11 411.00,716.71 411.00,717.20 " +
        "C 411.00,717.69 412.46,717.84 414.25,717.54 C 416.04,717.23 424.48,716.10 433.00,715.02 Z";

    private static final String PATH_LETTER_F =
        "M 805.07,904.79 C 795.22,889.20 780.81,866.69 749.82,818.50 C 737.45,799.25 716.16,765.95 702.52,744.50 " +
        "C 688.87,723.05 676.48,703.70 674.98,701.50 L 672.25,697.50 689.20,662.00 " +
        "C 701.74,635.76 706.92,625.89 709.10,624.16 C 713.43,620.72 715.33,616.37 716.03,608.35 " +
        "C 716.53,602.60 717.18,600.57 719.33,598.02 C 721.22,595.78 722.00,593.71 722.00,590.97 " +
        "C 722.00,588.23 722.73,586.32 724.50,584.41 C 727.39,581.28 727.57,579.60 725.50,574.65 " +
        "C 723.59,570.09 723.49,570.45 727.00,569.00 C 731.28,567.23 736.00,561.51 736.00,558.10 " +
        "C 736.00,555.48 734.34,552.44 728.92,545.10 L 726.77,542.19 730.10,529.35 " +
        "C 734.53,512.30 734.99,490.63 731.20,477.56 C 726.26,460.50 716.21,446.23 705.38,440.90 " +
        "C 697.78,437.16 684.46,437.55 673.00,441.85 C 657.72,447.58 641.66,458.06 626.34,472.31 " +
        "C 617.72,480.34 617.56,479.35 625.58,467.42 C 678.49,388.72 800.18,340.97 976.00,329.93 " +
        "C 998.69,328.50 1108.46,327.45 1107.71,328.67 C 1107.05,329.72 1094.73,344.70 1053.46,394.60 " +
        "C 1038.03,413.24 1021.66,433.11 1017.06,438.75 L 1008.72,449.00 911.43,449.00 L 814.15,449.00 812.32,451.40 " +
        "C 811.32,452.72 805.10,461.81 798.50,471.61 C 791.90,481.40 779.81,499.11 771.62,510.96 " +
        "C 763.44,522.81 756.53,533.06 756.27,533.75 C 755.88,534.75 784.77,535.00 898.64,535.01 " +
        "L 1041.50,535.03 993.83,582.51 L 946.17,630.00 882.61,630.00 L 819.05,630.00 812.28,635.85 " +
        "C 795.38,650.43 781.25,668.07 772.50,685.50 C 758.96,712.47 757.86,737.45 768.66,772.74 " +
        "C 777.02,800.10 801.00,875.81 809.66,902.25 C 812.14,909.81 814.01,916.47 813.82,917.04 " +
        "C 813.63,917.61 809.69,912.10 805.07,904.79 Z";

    private static final String PATH_SILHOUETTE =
        "M 660.78,666.25 C 648.87,649.62 642.29,636.80 639.61,625.07 C 638.93,622.08 637.73,619.34 636.94,618.98 " +
        "C 624.51,613.25 615.28,605.51 609.48,595.96 C 606.04,590.31 599.96,575.32 600.04,572.72 " +
        "C 600.06,572.05 601.42,574.14 603.05,577.37 C 610.76,592.60 623.86,603.62 639.93,608.39 " +
        "C 642.92,609.27 647.36,610.00 649.80,610.00 L 654.23,610.00 648.23,606.00 " +
        "C 641.60,601.56 637.97,598.02 641.50,599.42 C 650.37,602.92 655.70,604.19 663.50,604.66 " +
        "L 672.50,605.21 667.12,602.45 C 659.74,598.67 649.63,588.97 643.83,580.12 " +
        "C 641.17,576.06 639.00,572.19 639.00,571.52 C 639.00,570.84 642.09,568.24 645.86,565.73 " +
        "C 677.02,545.01 702.53,512.69 710.72,483.54 C 712.18,478.36 713.68,474.31 714.07,474.54 " +
        "C 714.72,474.94 716.10,481.73 717.55,491.69 C 718.34,497.17 716.46,509.29 713.42,518.22 " +
        "C 712.09,522.14 711.00,526.73 711.01,528.43 C 711.02,532.84 715.29,541.40 721.56,549.61 " +
        "C 724.55,553.52 727.00,557.16 727.00,557.69 C 727.00,559.19 722.85,562.54 719.21,563.98 " +
        "C 714.34,565.90 713.51,568.20 715.60,574.01 C 717.73,579.94 716.99,581.20 710.23,583.03 " +
        "C 707.63,583.74 705.30,584.48 705.06,584.68 C 704.83,584.88 706.34,586.79 708.43,588.92 " +
        "C 712.07,592.65 712.14,592.86 710.19,593.90 C 707.68,595.24 705.60,601.23 706.34,604.97 " +
        "C 706.65,606.51 706.45,609.39 705.91,611.38 C 703.99,618.31 696.24,619.62 679.00,615.94 " +
        "C 673.77,614.83 668.11,614.17 666.41,614.47 C 659.44,615.73 656.39,623.42 657.42,637.19 " +
        "C 658.06,645.90 662.69,664.57 665.60,670.19 C 668.49,675.79 666.35,674.03 660.78,666.25 Z";

    private static volatile Path cachedA;
    private static volatile Path cachedF;
    private static volatile Path cachedSilhouette;

    private final boolean drawFloatingBadge;
    private final boolean safeModeAccent;
    private final Paint bgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint primaryPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint secondaryPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path drawA = new Path();
    private final Path drawF = new Path();
    private final Path drawSil = new Path();
    private final Matrix matrix = new Matrix();
    private final RectF badgeRect = new RectF();

    public AsaOfficialMarkView(Context context, boolean drawFloatingBadge, boolean safeModeAccent) {
        super(context);
        this.drawFloatingBadge = drawFloatingBadge;
        this.safeModeAccent = safeModeAccent;
        ensurePathsLoaded();

        bgPaint.setStyle(Paint.Style.FILL);
        bgPaint.setColor(COLOR_BADGE_BG);

        ringPaint.setStyle(Paint.Style.STROKE);
        ringPaint.setColor(safeModeAccent ? COLOR_RING_SAFEMODE : COLOR_RING_NORMAL);

        primaryPaint.setStyle(Paint.Style.FILL);
        primaryPaint.setColor(COLOR_PRIMARY);

        secondaryPaint.setStyle(Paint.Style.FILL);
        secondaryPaint.setColor(COLOR_SECONDARY);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;

        float d = getResources().getDisplayMetrics().density;
        float padX;
        float padY;
        if (drawFloatingBadge) {
            float stroke = Math.max(1.5f * d, 2f);
            ringPaint.setStrokeWidth(stroke);
            badgeRect.set(stroke * 0.5f, stroke * 0.5f, w - stroke * 0.5f, h - stroke * 0.5f);
            float corner = Math.min(w, h) * 0.34f;
            canvas.drawRoundRect(badgeRect, corner, corner, bgPaint);
            canvas.drawRoundRect(badgeRect, corner, corner, ringPaint);
            padX = w * 0.14f;
            padY = h * 0.18f;
        } else {
            padX = 0f;
            padY = 0f;
        }

        float availW = Math.max(1f, w - padX * 2f);
        float availH = Math.max(1f, h - padY * 2f);
        float scale = Math.min(availW / VIEWPORT_W, availH / VIEWPORT_H);
        float tx = (w - VIEWPORT_W * scale) * 0.5f;
        float ty = (h - VIEWPORT_H * scale) * 0.5f;

        matrix.reset();
        matrix.postTranslate(OFFSET_X, OFFSET_Y);
        matrix.postScale(scale, scale);
        matrix.postTranslate(tx, ty);

        drawA.set(cachedA);
        drawA.transform(matrix);
        drawF.set(cachedF);
        drawF.transform(matrix);
        drawSil.set(cachedSilhouette);
        drawSil.transform(matrix);

        canvas.drawPath(drawA, primaryPaint);
        canvas.drawPath(drawF, secondaryPaint);
        canvas.drawPath(drawSil, secondaryPaint);
    }

    private static void ensurePathsLoaded() {
        if (cachedA != null && cachedF != null && cachedSilhouette != null) return;
        synchronized (AsaOfficialMarkView.class) {
            if (cachedA == null) cachedA = parseAbsoluteSvgPath(PATH_LETTER_A);
            if (cachedF == null) cachedF = parseAbsoluteSvgPath(PATH_LETTER_F);
            if (cachedSilhouette == null) cachedSilhouette = parseAbsoluteSvgPath(PATH_SILHOUETTE);
        }
    }

    private static Path parseAbsoluteSvgPath(String data) {
        Path path = new Path();
        path.setFillType(Path.FillType.EVEN_ODD);
        String[] tokens = data.trim().split("[\\s,]+");
        int i = 0;
        char cmd = 0;
        while (i < tokens.length) {
            String tok = tokens[i];
            if (tok.length() == 1 && Character.isLetter(tok.charAt(0))) {
                cmd = tok.charAt(0);
                i++;
                if (cmd == 'Z' || cmd == 'z') {
                    path.close();
                    continue;
                }
            }
            if (cmd == 'M') {
                float x = Float.parseFloat(tokens[i++]);
                float y = Float.parseFloat(tokens[i++]);
                path.moveTo(x, y);
                cmd = 'L';
            } else if (cmd == 'L') {
                float x = Float.parseFloat(tokens[i++]);
                float y = Float.parseFloat(tokens[i++]);
                path.lineTo(x, y);
            } else if (cmd == 'C') {
                float x1 = Float.parseFloat(tokens[i++]);
                float y1 = Float.parseFloat(tokens[i++]);
                float x2 = Float.parseFloat(tokens[i++]);
                float y2 = Float.parseFloat(tokens[i++]);
                float x3 = Float.parseFloat(tokens[i++]);
                float y3 = Float.parseFloat(tokens[i++]);
                path.cubicTo(x1, y1, x2, y2, x3, y3);
            } else {
                i++;
            }
        }
        return path;
    }
}
