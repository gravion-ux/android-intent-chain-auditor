package com.example.vaultpay;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

// Synthetic vulnerable sample: forwards a nested intent without validation.
public class RouterActivity extends Activity {
    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent next = (Intent) getIntent().getParcelableExtra("next");
        if (next != null) {
            startActivity(next);
        }
    }
}
