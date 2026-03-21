package ninja.ssrf;

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;

/**
 * Entry point for Ninja SSRF Burp extension.
 * Uses Proxy HTTP history; no per-request listener.
 * Auto Exploit SSRF is available via right-click on a request in the Ninja SSRF Analysis table.
 */
public class BurpExtender implements IBurpExtender {

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        callbacks.setExtensionName("Ninja SSRF");

        NinjaSSRFTab tab = new NinjaSSRFTab(callbacks);
        callbacks.addSuiteTab(tab);

        callbacks.printOutput("Ninja SSRF loaded. Use the Ninja SSRF tab to review detected endpoints. Right-click a request and choose 'Auto Exploit SSRF' to run the exploiter.");
    }
}
