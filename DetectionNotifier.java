package com.kaua.ritmo;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.provider.Settings;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Registra detecções e cuida dos avisos (notificação persistente e janela). */
public final class DetectionNotifier {
    private static final String CHANNEL_ID = "ritmo_detector";
    private static final int ALERT_ID = 100;
    private static final int STOPPED_ID = 101;

    private DetectionNotifier() {}

    public static OccurrenceStore store(Context c) {
        return new OccurrenceStore(c.getApplicationContext().getFilesDir());
    }

    public static String when(long ts) {
        return new SimpleDateFormat("dd/MM/yyyy 'às' HH:mm", new Locale("pt", "BR")).format(new Date(ts));
    }

    static void detected(Context c, String domain) {
        OccurrenceStore.Occurrence o = store(c).record(domain, System.currentTimeMillis());
        if (o == null) return;
        boolean window = BlocklistStore.isWindowAlert(c);
        boolean canDraw = Settings.canDrawOverlays(c);
        // Sem permissão para a janela, a notificação serve de reserva.
        if (BlocklistStore.isNotificationAlert(c) || (window && !canDraw)) post(c, o);
        if (window && canDraw) {
            try {
                c.startService(new Intent(c, BlockedOverlayService.class)
                        .putExtra(BlockedOverlayService.EXTRA_DOMAIN, o.domain)
                        .putExtra(BlockedOverlayService.EXTRA_OCCURRENCE, o.id));
            } catch (Exception e) {
                post(c, o);
            }
        }
    }

    static void answer(Context c, long id, boolean relapsed) {
        store(c).answer(id, relapsed);
        cancel(c, id);
    }

    static void discard(Context c, long id) {
        store(c).discard(id);
        cancel(c, id);
    }

    static void clear(Context c) {
        for (OccurrenceStore.Occurrence o : store(c).all()) cancel(c, o.id);
        store(c).clear();
    }

    /** Recria (ou remove) os avisos conforme as pendências e a configuração. */
    static void refresh(Context c) {
        for (OccurrenceStore.Occurrence o : store(c).all()) {
            if (OccurrenceStore.PENDING.equals(o.state) && BlocklistStore.isNotificationAlert(c)) post(c, o);
            else cancel(c, o.id);
        }
    }

    private static NotificationManager manager(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(
                CHANNEL_ID, "Detector de recaídas", NotificationManager.IMPORTANCE_HIGH));
        return nm;
    }

    private static void cancel(Context c, long id) {
        manager(c).cancel(String.valueOf(id), ALERT_ID);
    }

    private static PendingIntent action(Context c, String action, long id) {
        Intent i = new Intent(c, OccurrenceActionReceiver.class)
                .setAction(action)
                .setData(Uri.parse("ritmo://occurrence/" + id))
                .putExtra(OccurrenceActionReceiver.EXTRA_ID, id);
        return PendingIntent.getBroadcast(c, 0, i,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private static PendingIntent openApp(Context c) {
        Intent i = new Intent(c, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        return PendingIntent.getActivity(c, 1, i,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    static void post(Context c, OccurrenceStore.Occurrence o) {
        Notification n = new Notification.Builder(c, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("Você recaiu?")
                .setContentText(o.domain + " • " + when(o.detectedAt))
                .setWhen(o.detectedAt)
                .setShowWhen(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setContentIntent(openApp(c))
                .setOngoing(true)
                .setAutoCancel(false)
                .setOnlyAlertOnce(true)
                // Android 14+ permite deslizar avisos fixos: o receptor recria.
                .setDeleteIntent(action(c, OccurrenceActionReceiver.DISMISSED, o.id))
                .addAction(new Notification.Action.Builder(null, "Sim",
                        action(c, OccurrenceActionReceiver.YES, o.id)).build())
                .addAction(new Notification.Action.Builder(null, "Não",
                        action(c, OccurrenceActionReceiver.NO, o.id)).build())
                .build();
        manager(c).notify(String.valueOf(o.id), ALERT_ID, n);
    }

    static void vpnStopped(Context c) {
        Notification n = new Notification.Builder(c, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle("Proteção do Ritmo parada")
                .setContentText("A internet segue normal. Abra o Ritmo para reativar.")
                .setContentIntent(openApp(c))
                .setAutoCancel(true)
                .build();
        manager(c).notify(STOPPED_ID, n);
    }
}
