package ninja.ssrf;

import burp.IBurpExtender;
import burp.IBurpExtenderCallbacks;

/**
 * Entry point for Ninja SSRF Burp extension.
 * Typical flow: pull in-scope items on the Analysis tab, then use the context menu to open attacks (Param selector).
 * Extensions → Ninja SSRF lists each attack; Param selector shows the matching module after parameters are chosen.
 * Auto Exploit SSRF: right-click a row in the Analysis table.
 */
public class BurpExtender implements IBurpExtender {

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        callbacks.setExtensionName("Ninja SSRF");

        NinjaSSRFTab tab = null;
        try {
            callbacks.printOutput("Ninja SSRF: creating NinjaSSRFTab...");
            tab = new NinjaSSRFTab(callbacks);
            callbacks.addSuiteTab(tab);
            callbacks.printOutput("Ninja SSRF: suite tab registered: " + tab.getTabCaption());
        } catch (Throwable t) {
            // Make failures visible in Extender → Output. This avoids "tab missing" mystery.
            String msg = "Ninja SSRF: failed to create/register suite tab: " + t;
            callbacks.printOutput(msg);
            try {
                java.io.StringWriter sw = new java.io.StringWriter();
                java.io.PrintWriter pw = new java.io.PrintWriter(sw);
                t.printStackTrace(pw);
                callbacks.printOutput(sw.toString());
            } catch (Exception ignored) { /* ignore */ }
        }

        if (tab != null) {
            final NinjaSSRFTab tabRef = tab;
            callbacks.registerContextMenuFactory(invocation -> tabRef.buildContextMenuItems(invocation));
        }

        callbacks.printOutput("Ninja SSRF: Analysis tab — Pull new in-scope items, then attack from the table context menu. "
                + "Extensions → Ninja SSRF lists each attack; Param selector opens with only that module after you add parameters.");
    }
}
