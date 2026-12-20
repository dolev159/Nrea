package com.nrea.pocketgrove;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        int harvest = GroveRules.harvest(3, 2);
        TextView view = new TextView(this);
        view.setText("Pocket Grove harvest=" + harvest + " ready=" + GroveRules.ready(harvest));
        setContentView(view);
    }
}
