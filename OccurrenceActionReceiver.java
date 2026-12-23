package com.kaua.ritmo;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class OccurrenceActionReceiver extends BroadcastReceiver {
    static final String YES = "com.kaua.ritmo.RELAPSE_YES";
    static final String NO = "com.kaua.ritmo.RELAPSE_NO";
    static final String DISMISSED = "com.kaua.ritmo.ALERT_DISMISSED";
    static final String EXTRA_ID = "occurrence_id";

    @Override
    public void onReceive(Context context, Intent intent) {
        long id = intent.getLongExtra(EXTRA_ID, 0);
        String action = intent.getAction();
        if (YES.equals(action) || NO.equals(action)) {
            DetectionNotifier.answer(context, id, YES.equals(action));
        } else if (DISMISSED.equals(action)) {
            OccurrenceStore.Occurrence o = DetectionNotifier.store(context).find(id);
            if (o != null && OccurrenceStore.PENDING.equals(o.state)
                    && BlocklistStore.isNotificationAlert(context)) {
                DetectionNotifier.post(context, o);
            }
        }
    }
}
