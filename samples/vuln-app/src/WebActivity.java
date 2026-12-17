package com.example.vaultpay;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

// Synthetic vulnerable sample: intent URL + JS bridge in one WebView.
public class WebActivity extends Activity {
    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WebView web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setAllowUniversalAccessFromFileURLs(true);
        web.addJavascriptInterface(new Bridge(), "VaultBridge");
        web.loadUrl(getIntent().getDataString());
    }

    static class Bridge {
        @android.webkit.JavascriptInterface
        public String token() { return "sample"; }
    }
}
