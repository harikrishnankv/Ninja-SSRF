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

        NinjaSSRFTab tab = new NinjaSSRFTab(callbacks);
        callbacks.addSuiteTab(tab);

        callbacks.registerContextMenuFactory(invocation -> tab.buildContextMenuItems(invocation));

        callbacks.printOutput("Ninja SSRF: Analysis tab — Pull new in-scope items, then attack from the table context menu. "
                + "Extensions → Ninja SSRF lists each attack; Param selector opens with only that module after you add parameters.");
    }
}
