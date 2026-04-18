package ninja.ssrf;

import burp.IBurpExtenderCallbacks;
import burp.IContextMenuFactory;
import burp.IContextMenuInvocation;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.ITab;
import burp.IRequestInfo;

import ninja.ssrf.ui.SortableTableHelper;

import javax.swing.*;
import javax.swing.SortOrder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import javax.swing.table.TableModel;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;
import java.awt.*;
import ninja.ssrf.exploit.SSRFExploiterTab;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Ninja SSRF main tab.
 * - Analysis sub-tab: pull in-scope proxy history, list SSRF candidates, context menu to open attacks (Param selector).
 * - Attacks sub-tab: created lazily when user runs an attack or Extensions → Ninja SSRF → Attack selection.
 */
public class NinjaSSRFTab extends JPanel implements ITab {

    private static final Color URL_PARAM_COLOR = new Color(220, 240, 255);
    private static final Color BODY_PARAM_COLOR = new Color(255, 245, 220);
    private static final Color COOKIE_COLOR = new Color(230, 255, 230);
    private static final Color HEADER_COLOR = new Color(240, 230, 255);
    private static final int BATCH_SIZE = 50;
    private static final int BATCH_DELAY_MS = 120;

    /** Extension submenu: which attack workspace to open after param selection. */
    private enum ExtensionAttackKind {
        ALL, INTERNAL_PORTS, DOS_HEAVY, FILE_METADATA, OPEN_REDIRECT, AUTO_EXPLOIT
    }

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;

    private final List<SSRFCandidate> candidates = new CopyOnWriteArrayList<>();
    private final Set<String> seenKeys = ConcurrentHashMap.newKeySet();

    private final CandidatesTableModel tableModel;
    private final JTable table;
    private final JTextArea requestArea;
    private final JTextArea responseArea;

    private final Highlighter.HighlightPainter urlHighlightPainter =
            new DefaultHighlighter.DefaultHighlightPainter(new Color(173, 216, 230));
    private final Highlighter.HighlightPainter bodyHighlightPainter =
            new DefaultHighlighter.DefaultHighlightPainter(new Color(255, 228, 181));
    private final Highlighter.HighlightPainter cookieHighlightPainter =
            new DefaultHighlighter.DefaultHighlightPainter(new Color(144, 238, 144));
    private final Highlighter.HighlightPainter headerHighlightPainter =
            new DefaultHighlighter.DefaultHighlightPainter(new Color(200, 180, 255));

    private int lastProcessedHistoryIndex = 0;
    private volatile boolean scanning = false;
    private JButton pullButton;

    private final JTabbedPane tabbedPane;
    private final JPanel analysisPanel;
    private NinjaSSRFAttackTab attackPanel; // created lazily on first Attack All
    private SSRFExploiterTab exploiterPanel; // created lazily on first Detection Module launch
    private JComponent internalConfigPanel;  // lazily created Internal/XSPA tab
    private JComponent dosConfigPanel;       // lazily created DoS/Heavy-file tab
    private JComponent fileConfigPanel;      // lazily created Internal file/metadata tab
    private JComponent openRedirectConfigPanel;

    private enum SubTabType {
        ATTACK,
        EXPLOITER,
        INTERNAL_CONFIG,
        DOS_CONFIG,
        FILE_CONFIG,
        REDIRECT_CONFIG
    }

    public NinjaSSRFTab(IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();

        setLayout(new BorderLayout());
        tabbedPane = new JTabbedPane();
        analysisPanel = new JPanel(new BorderLayout());

        // Analysis table and context menu
        tableModel = new CandidatesTableModel(candidates);
        table = new JTable(tableModel);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) onRowSelected();
        });
        table.getColumnModel().getColumn(3).setCellRenderer(new DetectionTypeRenderer());
        // First column shows visible request count/index.
        TableRowSorter<TableModel> analysisSorter = SortableTableHelper.install(table, 0, SortOrder.DESCENDING);
        Comparator<Object> strCmp = (a, b) -> {
            String sa = a == null ? "" : a.toString();
            String sb = b == null ? "" : b.toString();
            return sa.compareToIgnoreCase(sb);
        };
        SortableTableHelper.setComparator(analysisSorter, 1, strCmp);
        SortableTableHelper.setComparator(analysisSorter, 2, strCmp);
        SortableTableHelper.setComparator(analysisSorter, 4, strCmp);
        SortableTableHelper.setComparator(analysisSorter, 3, (a, b) -> {
            String la = a instanceof SSRFCandidate.DetectionType
                    ? ((SSRFCandidate.DetectionType) a).getLabel() : "";
            String lb = b instanceof SSRFCandidate.DetectionType
                    ? ((SSRFCandidate.DetectionType) b).getLabel() : "";
            return la.compareToIgnoreCase(lb);
        });
        DefaultTableCellRenderer analysisSeqRenderer = new DefaultTableCellRenderer();
        analysisSeqRenderer.setHorizontalAlignment(SwingConstants.RIGHT);
        table.getColumnModel().getColumn(0).setCellRenderer(analysisSeqRenderer);
        analysisSorter.addRowSorterListener(e -> SwingUtilities.invokeLater(() -> {
            table.revalidate();
            table.repaint();
        }));

        JPopupMenu menu = new JPopupMenu();

        JMenuItem internalXspa = new JMenuItem("Internal Port enumeration / XSPA");
        internalXspa.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length != 1) {
                return; // only for single-selection
            }
            int r = rows[0];
            int mr = SortableTableHelper.viewToModel(table, r);
            if (mr < 0 || mr >= candidates.size()) return;
            java.util.List<SSRFCandidate> selected = new java.util.ArrayList<>();
            selected.add(candidates.get(mr));
            openAttackTab(selected);
            if (attackPanel != null) {
                attackPanel.setActiveAttackModeInternalPorts();
            }
        });
        JMenuItem dosHeavy = new JMenuItem("DoS via heavy file");
        dosHeavy.addActionListener(e -> {
            int row = table.getSelectedRow();
            int mr = SortableTableHelper.viewToModel(table, row);
            if (mr < 0 || mr >= candidates.size()) {
                return;
            }
            SSRFCandidate c = candidates.get(mr);
            java.util.List<SSRFCandidate> selected = new java.util.ArrayList<>();
            selected.add(c);
            // Step 1: move to Attacks tab with this target loaded.
            openAttackTab(selected);
            // Step 2 (parameter selection) happens inside the Attacks tab UI.
            if (attackPanel != null) {
                attackPanel.setActiveAttackModeDosHeavy();
            }
        });
        JMenuItem fileRead = new JMenuItem("Internal file / metadata read");
        fileRead.addActionListener(e -> {
            int row = table.getSelectedRow();
            int mr = SortableTableHelper.viewToModel(table, row);
            if (mr < 0 || mr >= candidates.size()) {
                return;
            }
            SSRFCandidate c = candidates.get(mr);
            java.util.List<SSRFCandidate> selected = new java.util.ArrayList<>();
            selected.add(c);
            // Step 1: move to Attacks tab with this target loaded.
            openAttackTab(selected);
            // Step 2 (parameter selection) happens inside the Attacks tab UI.
            if (attackPanel != null) {
                attackPanel.setActiveAttackModeFileMetadata();
            }
        });
        JMenuItem openRedirect = new JMenuItem("Open redirect scan");
        openRedirect.setToolTipText("Attacks tab → select parameters → Open redirect configuration…");
        openRedirect.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length == 0) {
                int r = table.getSelectedRow();
                if (r >= 0) rows = new int[]{r};
            }
            if (rows == null || rows.length == 0) return;
            int row = rows[0];
            int mr = SortableTableHelper.viewToModel(table, row);
            if (mr < 0 || mr >= candidates.size()) return;
            SSRFCandidate c = candidates.get(mr);
            java.util.List<SSRFCandidate> selected = new java.util.ArrayList<>();
            selected.add(c);
            openAttackTab(selected);
            if (attackPanel != null) {
                attackPanel.setActiveAttackModeOpenRedirect();
                // Param selector first; user opens "Open redirect configuration" when ready.
            }
        });
        JMenuItem detectionModule = new JMenuItem("Detection Module");
        detectionModule.setToolTipText("Single: Param selector flow. Multi-select: bulk Quick collaborator checks.");
        detectionModule.addActionListener(e -> {
            int[] rows = table.getSelectedRows();
            if (rows == null || rows.length == 0) {
                int r = table.getSelectedRow();
                if (r >= 0) rows = new int[]{r};
            }
            if (rows == null || rows.length == 0) return;
            if (rows.length > 1) {
                List<SSRFCandidate> bulkCandidates = new ArrayList<>();
                for (int row : rows) {
                    int mr = SortableTableHelper.viewToModel(table, row);
                    if (mr < 0 || mr >= candidates.size()) continue;
                    SSRFCandidate c = candidates.get(mr);
                    if (c != null && c.getMessageInfo() != null) {
                        bulkCandidates.add(c);
                    }
                }
                if (!bulkCandidates.isEmpty()) {
                    openExploiterTabBulkQuick(bulkCandidates);
                }
            } else {
                int row = rows[0];
                int mr = SortableTableHelper.viewToModel(table, row);
                if (mr < 0 || mr >= candidates.size()) return;
                SSRFCandidate c = candidates.get(mr);
                java.util.List<SSRFCandidate> selected = new java.util.ArrayList<>();
                selected.add(c);
                openAttackTab(selected);
                if (attackPanel != null) {
                    attackPanel.setActiveAttackModeAutoExploit();
                }
            }
        });
        menu.add(detectionModule);

        JMenu attackModuleMenu = new JMenu("Attack module");
        attackModuleMenu.add(internalXspa);
        attackModuleMenu.add(dosHeavy);
        attackModuleMenu.add(fileRead);
        attackModuleMenu.add(openRedirect);
        menu.add(attackModuleMenu);

        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mousePressed(java.awt.event.MouseEvent e) { maybeShow(e); }
            @Override
            public void mouseReleased(java.awt.event.MouseEvent e) { maybeShow(e); }
            private void maybeShow(java.awt.event.MouseEvent e) {
                if (e.isPopupTrigger()) {
                    int row = table.rowAtPoint(e.getPoint());
                    if (row != -1 && !table.isRowSelected(row)) {
                        table.setRowSelectionInterval(row, row);
                    }
                    int[] rows = table.getSelectedRows();
                    // Enable individual single-target attacks only for single-selection
                    boolean single = rows != null && rows.length == 1;
                    detectionModule.setEnabled(rows != null && rows.length > 0);
                    internalXspa.setEnabled(single);
                    dosHeavy.setEnabled(single);
                    fileRead.setEnabled(single);
                    openRedirect.setEnabled(single);
                    attackModuleMenu.setEnabled(single);
                    menu.show(e.getComponent(), e.getX(), e.getY());
                }
            }
        });

        JScrollPane tableScroll = new JScrollPane(table);
        tableScroll.setPreferredSize(new Dimension(800, 200));

        requestArea = new JTextArea(12, 80);
        requestArea.setEditable(false);
        requestArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        responseArea = new JTextArea(12, 80);
        responseArea.setEditable(false);
        responseArea.setFont(new Font("Monospaced", Font.PLAIN, 12));

        JPanel detailPanel = new JPanel(new GridLayout(2, 1, 0, 4));
        detailPanel.add(new JScrollPane(createLabeledPanel("Request", requestArea)));
        detailPanel.add(new JScrollPane(createLabeledPanel("Response", responseArea)));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detailPanel);
        split.setResizeWeight(0.35);

        analysisPanel.add(split, BorderLayout.CENTER);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        pullButton = new JButton("Pull new in-scope items");
        pullButton.addActionListener(e -> pullNewInScope());
        toolbar.add(pullButton);
        JButton removeBtn = new JButton("Remove selected");
        removeBtn.addActionListener(e -> removeSelected());
        toolbar.add(removeBtn);
        JButton clearBtn = new JButton("Clear all");
        clearBtn.addActionListener(e -> clearAll());
        toolbar.add(clearBtn);
        analysisPanel.add(toolbar, BorderLayout.NORTH);

        tabbedPane.addTab("Analysis", analysisPanel);
        add(tabbedPane, BorderLayout.CENTER);
    }

    private JPanel createLabeledPanel(String title, JTextArea area) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(new JScrollPane(area), BorderLayout.CENTER);
        return p;
    }

    /**
     * Lazily create and show the Attacks sub-tab, and load the selected candidates into it.
     * Analysis-driven opens use the default: attack config buttons visible immediately.
     */
    private void openAttackTab(java.util.List<SSRFCandidate> selected) {
        openAttackTab(selected, false);
    }

    /**
     * @param hideAttackToolbarUntilParams when {@code true} (Extensions menu), hide attack config buttons
     *                                       until at least one parameter is under "Parameters to attack".
     */
    private void openAttackTab(java.util.List<SSRFCandidate> selected, boolean hideAttackToolbarUntilParams) {
        if (attackPanel == null) {
            attackPanel = new NinjaSSRFAttackTab(callbacks);
            addClosableSubTab("Param selector", attackPanel, SubTabType.ATTACK);
        }
        attackPanel.setHideAttackToolbarUntilParamsAdded(hideAttackToolbarUntilParams);
        attackPanel.openAttackFor(selected);
        tabbedPane.setSelectedComponent(attackPanel);
    }

    /**
     * Open the SSRF Detection sub-tab and run detection for the given request.
     */
    private void openExploiterTab(IHttpRequestResponse message) {
        if (exploiterPanel == null) {
            exploiterPanel = new SSRFExploiterTab(callbacks);
            addClosableSubTab("SSRF Detection", exploiterPanel, SubTabType.EXPLOITER);
        }
        exploiterPanel.loadAndExploit(message, false);
        tabbedPane.setSelectedComponent(exploiterPanel);
    }

    private void openExploiterTabBulkQuick(List<SSRFCandidate> bulkCandidates) {
        if (bulkCandidates == null || bulkCandidates.isEmpty()) {
            return;
        }
        if (exploiterPanel == null) {
            exploiterPanel = new SSRFExploiterTab(callbacks);
            addClosableSubTab("SSRF Detection", exploiterPanel, SubTabType.EXPLOITER);
        }
        exploiterPanel.loadAndRunBulkQuickFromAnalysis(bulkCandidates);
        tabbedPane.setSelectedComponent(exploiterPanel);
    }

    /**
     * Open SSRF Detection from Param selector and use only currently selected attack parameters.
     */
    public void openAutoExploitForCurrentTargetFromParamSelector() {
        if (attackPanel == null) {
            return;
        }
        IHttpRequestResponse msg = attackPanel.getCurrentTargetMessageForAutoExploit();
        if (msg == null) {
            JOptionPane.showMessageDialog(this,
                    "Select a target first in the Param selector.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        List<String> selectedParamKeys = attackPanel.getCurrentTargetAttackParamKeysForAutoExploit();
        if (selectedParamKeys == null || selectedParamKeys.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "Add at least one row under \"Parameters to attack\" before running Auto Exploit.",
                    "Ninja SSRF", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if (exploiterPanel == null) {
            exploiterPanel = new SSRFExploiterTab(callbacks);
            addClosableSubTab("SSRF Detection", exploiterPanel, SubTabType.EXPLOITER);
        }
        exploiterPanel.loadAndExploitFromParamSelector(msg, selectedParamKeys, false);
        tabbedPane.setSelectedComponent(exploiterPanel);
    }

    /**
     * Close the SSRF Detection sub-tab.
     */
    public void closeExploiterTab() {
        if (exploiterPanel != null) {
            tabbedPane.remove(exploiterPanel);
            exploiterPanel = null;
        }
    }

    /**
     * Close the Attacks sub-tab (and any Internal/XSPA tab), clearing associated state.
     */
    public void closeAttackTab() {
        if (attackPanel == null) {
            return;
        }
        // Remove Internal/XSPA tab first if present
        if (internalConfigPanel != null) {
            tabbedPane.remove(internalConfigPanel);
            internalConfigPanel = null;
        }
        if (dosConfigPanel != null) {
            tabbedPane.remove(dosConfigPanel);
            dosConfigPanel = null;
        }
        if (fileConfigPanel != null) {
            tabbedPane.remove(fileConfigPanel);
            fileConfigPanel = null;
        }
        if (openRedirectConfigPanel != null) {
            tabbedPane.remove(openRedirectConfigPanel);
            openRedirectConfigPanel = null;
        }
        // Let the attack panel release heavy state and dialogs
        attackPanel.disposeAllAttackState();
        tabbedPane.remove(attackPanel);
        attackPanel = null;
    }

    /**
     * Ensure the Internal/XSPA configuration sub-tab exists, creating it from the
     * attack panel's configuration UI if needed.
     */
    private void ensureInternalConfigTab() {
        if (attackPanel == null) {
            return;
        }
        if (internalConfigPanel == null) {
            internalConfigPanel = attackPanel.getInternalConfigPanel();
            addClosableSubTab("Internal / XSPA", internalConfigPanel, SubTabType.INTERNAL_CONFIG);
        }
    }

    /**
     * Close the Internal/XSPA configuration sub-tab only, clearing its state.
     */
    public void closeInternalConfigTab() {
        if (internalConfigPanel != null) {
            tabbedPane.remove(internalConfigPanel);
            internalConfigPanel = null;
        }
        if (attackPanel != null) {
            attackPanel.onInternalConfigClosed();
        }
    }

    /**
     * Close the DoS/Heavy-file configuration sub-tab only, clearing its state.
     */
    public void closeDosConfigTab() {
        if (dosConfigPanel != null) {
            tabbedPane.remove(dosConfigPanel);
            dosConfigPanel = null;
        }
        if (attackPanel != null) {
            attackPanel.onDosConfigClosed();
        }
    }

    /**
     * Close the Internal files / Metadata configuration sub-tab only, clearing its state.
     */
    public void closeFileConfigTab() {
        if (fileConfigPanel != null) {
            tabbedPane.remove(fileConfigPanel);
            fileConfigPanel = null;
        }
        if (attackPanel != null) {
            attackPanel.onFileConfigClosed();
        }
    }

    /**
     * Ensure the DoS/Heavy-file configuration sub-tab exists, creating it from the
     * attack panel's configuration UI if needed.
     */
    private void ensureDosConfigTab() {
        if (attackPanel == null) {
            return;
        }
        if (dosConfigPanel == null) {
            dosConfigPanel = attackPanel.getDosConfigPanel();
            addClosableSubTab("DoS / Heavy file", dosConfigPanel, SubTabType.DOS_CONFIG);
        }
    }

    /**
     * Open the DoS/Heavy-file configuration tab for the current target selected
     * in the Attacks UI.
     */
    public void openDosConfigForCurrentTarget() {
        if (attackPanel == null) {
            return;
        }
        ensureDosConfigTab();
        attackPanel.showDosConfigForCurrentTarget();
        if (dosConfigPanel != null) {
            tabbedPane.setSelectedComponent(dosConfigPanel);
        }
    }

    /**
     * Ensure the Internal file/metadata configuration sub-tab exists, creating it from the
     * attack panel's configuration UI if needed.
     */
    private void ensureFileConfigTab() {
        if (attackPanel == null) {
            return;
        }
        if (fileConfigPanel == null) {
            fileConfigPanel = attackPanel.getFileConfigPanel();
            addClosableSubTab("Internal files / Metadata", fileConfigPanel, SubTabType.FILE_CONFIG);
        }
    }

    /**
     * Open the Internal file/metadata configuration tab for the current target selected
     * in the Attacks UI.
     */
    public void openFileConfigForCurrentTarget() {
        if (attackPanel == null) {
            return;
        }
        ensureFileConfigTab();
        attackPanel.showFileConfigForCurrentTarget();
        if (fileConfigPanel != null) {
            tabbedPane.setSelectedComponent(fileConfigPanel);
        }
    }

    public void closeOpenRedirectConfigTab() {
        if (openRedirectConfigPanel != null) {
            tabbedPane.remove(openRedirectConfigPanel);
            openRedirectConfigPanel = null;
        }
        if (attackPanel != null) {
            attackPanel.onOpenRedirectConfigClosed();
        }
    }

    private void ensureOpenRedirectConfigTab() {
        if (attackPanel == null) {
            return;
        }
        if (openRedirectConfigPanel == null) {
            openRedirectConfigPanel = attackPanel.getOpenRedirectConfigPanel();
            addClosableSubTab("Open redirect", openRedirectConfigPanel, SubTabType.REDIRECT_CONFIG);
        }
    }

    public void openOpenRedirectConfigForCurrentTarget() {
        if (attackPanel == null) {
            return;
        }
        ensureOpenRedirectConfigTab();
        attackPanel.showOpenRedirectConfigForCurrentTarget();
        if (openRedirectConfigPanel != null) {
            tabbedPane.setSelectedComponent(openRedirectConfigPanel);
        }
    }

    /**
     * Open the Internal/XSPA configuration tab for the current target selected
     * in the Attacks UI.
     */
    public void openInternalConfigForCurrentTarget() {
        if (attackPanel == null) {
            return;
        }
        ensureInternalConfigTab();
        attackPanel.showInternalConfigForCurrentTarget();
        if (internalConfigPanel != null) {
            tabbedPane.setSelectedComponent(internalConfigPanel);
        }
    }

    /**
     * Pull new in-scope items from Proxy HTTP history.
     * Processes up to BATCH_SIZE items at a time in a background thread,
     * sleeping briefly between batches to avoid UI lag.
     */
    private void pullNewInScope() {
        if (scanning) {
            return;
        }
        final IHttpRequestResponse[] history = callbacks.getProxyHistory();
        if (history == null || history.length == 0) {
            JOptionPane.showMessageDialog(this,
                    "Proxy HTTP history is empty. Browse your target through Burp Proxy first.",
                    "Ninja SSRF",
                    JOptionPane.INFORMATION_MESSAGE);
            lastProcessedHistoryIndex = 0;
            return;
        }

        final int len = history.length;
        if (lastProcessedHistoryIndex >= len) {
            JOptionPane.showMessageDialog(this,
                    "No new HTTP history entries since last pull.",
                    "Ninja SSRF",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        scanning = true;
        pullButton.setEnabled(false);

        new Thread(() -> {
            int from = lastProcessedHistoryIndex;
            int inScopeCount = 0;
            while (from < len) {
                int to = Math.min(from + BATCH_SIZE, len);
                java.util.List<SSRFCandidate> batch = new java.util.ArrayList<>();
                for (int i = from; i < to; i++) {
                    IHttpRequestResponse item = history[i];
                    if (item == null) continue;
                    byte[] request = item.getRequest();
                    if (request == null) continue;
                    IRequestInfo info = helpers.analyzeRequest(item.getHttpService(), request);
                    java.net.URL url = info.getUrl();
                    if (!callbacks.isInScope(url)) {
                        continue;
                    }
                    inScopeCount++;
                    SSRFCandidate c = SSRFScanner.analyze(helpers, request, info, item);
                    if (c != null) {
                        if (seenKeys.add(c.dedupeKey())) {
                            batch.add(c);
                        }
                    }
                }
                if (!batch.isEmpty()) {
                    SwingUtilities.invokeLater(() -> {
                        int start = candidates.size();
                        candidates.addAll(batch);
                        if (!batch.isEmpty()) {
                            tableModel.fireTableRowsInserted(start, candidates.size() - 1);
                            SortableTableHelper.refreshSort(table);
                        }
                    });
                }
                from = to;
                lastProcessedHistoryIndex = from;
                if (from >= len) break;
                try {
                    Thread.sleep(BATCH_DELAY_MS);
                } catch (InterruptedException ignored) {
                    break;
                }
            }

            final int finalInScopeCount = inScopeCount;
            SwingUtilities.invokeLater(() -> {
                scanning = false;
                pullButton.setEnabled(true);
                if (finalInScopeCount == 0) {
                    JOptionPane.showMessageDialog(this,
                            "No in-scope items found in Proxy HTTP history. Add your target to scope first.",
                            "Ninja SSRF",
                            JOptionPane.INFORMATION_MESSAGE);
                }
            });
        }).start();
    }

    private void onRowSelected() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0 || viewRow >= table.getRowCount()) {
            requestArea.setText("");
            responseArea.setText("");
            clearRequestHighlights();
            return;
        }
        int modelRow = SortableTableHelper.viewToModel(table, viewRow);
        if (modelRow < 0 || modelRow >= candidates.size()) {
            requestArea.setText("");
            responseArea.setText("");
            clearRequestHighlights();
            return;
        }
        SSRFCandidate c = candidates.get(modelRow);
        IHttpRequestResponse msg = c.getMessageInfo();
        if (msg != null) {
            byte[] req = msg.getRequest();
            byte[] res = msg.getResponse();
            String reqText = req != null ? helpers.bytesToString(req) : "";
            String resText = res != null ? helpers.bytesToString(res) : "";
            requestArea.setText(reqText);
            responseArea.setText(resText);
            applyRequestHighlight(c);
        } else {
            requestArea.setText("");
            responseArea.setText("");
            clearRequestHighlights();
        }
    }

    private void clearRequestHighlights() {
        Highlighter h = requestArea.getHighlighter();
        h.removeAllHighlights();
    }

    private void applyRequestHighlight(SSRFCandidate c) {
        clearRequestHighlights();
        int hs = c.getHighlightStart();
        int he = c.getHighlightEnd();
        if (hs < 0 || he <= hs) {
            return;
        }
        Highlighter h = requestArea.getHighlighter();
        Highlighter.HighlightPainter painter;
        switch (c.getDetectionType()) {
            case URL_PARAM:
                painter = urlHighlightPainter;
                break;
            case COOKIE:
                painter = cookieHighlightPainter;
                break;
            case HEADER:
                painter = headerHighlightPainter;
                break;
            case BODY_PARAM:
            case BODY_SCHEME:
            default:
                painter = bodyHighlightPainter;
                break;
        }
        try {
            h.addHighlight(hs, he, painter);
            requestArea.setCaretPosition(hs);
        } catch (BadLocationException ignored) {
            // ignore bad offsets
        }
    }

    private void removeSelected() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) return;
        int modelRow = SortableTableHelper.viewToModel(table, viewRow);
        if (modelRow < 0 || modelRow >= candidates.size()) return;
        SSRFCandidate c = candidates.get(modelRow);
        seenKeys.remove(c.dedupeKey());
        candidates.remove(modelRow);
        tableModel.fireTableRowsDeleted(modelRow, modelRow);
        SortableTableHelper.refreshSort(table);
        requestArea.setText("");
        responseArea.setText("");
        clearRequestHighlights();
    }

    private void clearAll() {
        int n = candidates.size();
        candidates.clear();
        seenKeys.clear();
        // Reset history cursor so next pull re-evaluates all prior Proxy history entries.
        lastProcessedHistoryIndex = 0;
        if (n > 0) {
            tableModel.fireTableRowsDeleted(0, n - 1);
            SortableTableHelper.refreshSort(table);
        }
        requestArea.setText("");
        responseArea.setText("");
        clearRequestHighlights();
    }

    @Override
    public String getTabCaption() {
        return "Ninja SSRF";
    }

    @Override
    public Component getUiComponent() {
        return this;
    }

    /**
     * Add a sub-tab (anything except the primary Analysis tab) with a small "X" close button.
     */
    private void addClosableSubTab(String title, JComponent component, SubTabType type) {
        tabbedPane.addTab(title, component);
        int index = tabbedPane.indexOfComponent(component);
        if (index < 0) {
            return;
        }
        if (component == analysisPanel) {
            return;
        }

        JPanel tabHeader = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        tabHeader.setOpaque(false);
        JLabel lbl = new JLabel(title);
        JButton closeBtn = new JButton("x");
        closeBtn.setMargin(new Insets(0, 4, 0, 4));
        closeBtn.setBorder(BorderFactory.createEmptyBorder());
        closeBtn.setFocusable(false);
        closeBtn.addActionListener(e -> {
            switch (type) {
                case ATTACK:
                    closeAttackTab();
                    break;
                case EXPLOITER:
                    closeExploiterTab();
                    break;
                case INTERNAL_CONFIG:
                    closeInternalConfigTab();
                    break;
                case DOS_CONFIG:
                    closeDosConfigTab();
                    break;
                case FILE_CONFIG:
                    closeFileConfigTab();
                    break;
                case REDIRECT_CONFIG:
                    closeOpenRedirectConfigTab();
                    break;
                default:
                    break;
            }
        });
        tabHeader.add(lbl);
        tabHeader.add(closeBtn);
        tabbedPane.setTabComponentAt(index, tabHeader);
    }

    private static class CandidatesTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = { "Req #", "Method", "URL", "Detection", "Param" };
        private final List<SSRFCandidate> list;

        CandidatesTableModel(List<SSRFCandidate> list) {
            this.list = list;
        }

        @Override
        public int getRowCount() {
            return list.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int col) {
            return COLUMNS[col];
        }

        @Override
        public Object getValueAt(int row, int col) {
            SSRFCandidate c = list.get(row);
            switch (col) {
                case 0:
                    return row + 1;
                case 1:
                    return c.getMethod();
                case 2:
                    return c.getUrl();
                case 3:
                    return c.getDetectionType();
                case 4:
                    return c.getParamName();
                default:
                    return "";
            }
        }

        @Override
        public Class<?> getColumnClass(int column) {
            switch (column) {
                case 0:
                    return Integer.class;
                case 1:
                case 2:
                case 4:
                    return String.class;
                case 3:
                    return SSRFCandidate.DetectionType.class;
                default:
                    return Object.class;
            }
        }
    }

    private static class DetectionTypeRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                                                       boolean isSelected, boolean hasFocus, int row, int col) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, col);
            if (value instanceof SSRFCandidate.DetectionType) {
                SSRFCandidate.DetectionType dt = (SSRFCandidate.DetectionType) value;
                setText(dt.getLabel());
                if (!isSelected) {
                    Color bg;
                    switch (dt) {
                        case URL_PARAM:
                            bg = URL_PARAM_COLOR;
                            break;
                        case COOKIE:
                            bg = COOKIE_COLOR;
                            break;
                        case HEADER:
                            bg = HEADER_COLOR;
                            break;
                        case MANUAL:
                            bg = new Color(236, 236, 242);
                            break;
                        case BODY_PARAM:
                        case BODY_SCHEME:
                        default:
                            bg = BODY_PARAM_COLOR;
                            break;
                    }
                    setBackground(bg);
                }
            }
            return c;
        }
    }

    /**
     * Context menu entries for Repeater, Proxy history, etc. (registered from {@link BurpExtender}).
     */
    public List<JMenuItem> buildContextMenuItems(IContextMenuInvocation invocation) {
        IHttpRequestResponse[] messages = invocation.getSelectedMessages();
        if (messages == null || messages.length == 0) {
            return null;
        }
        boolean single = messages.length == 1;
        JMenu ninjaMenu = new JMenu("Ninja SSRF");

        JMenuItem attackAll = new JMenuItem("Attack All");
        attackAll.setToolTipText("Param selector: after you add parameters, all attack modules appear.");
        attackAll.addActionListener(e -> openFromExtensionMenu(messages, ExtensionAttackKind.ALL));
        ninjaMenu.add(attackAll);

        JMenuItem internalXspa = new JMenuItem("Internal Port enumeration / XSPA");
        internalXspa.setToolTipText("Single request only. After parameters are chosen, only this module is shown.");
        internalXspa.setEnabled(single);
        internalXspa.addActionListener(e -> openFromExtensionMenu(messages, ExtensionAttackKind.INTERNAL_PORTS));
        ninjaMenu.add(internalXspa);

        JMenuItem dosHeavy = new JMenuItem("DoS via heavy file");
        dosHeavy.setToolTipText("Single request only. After parameters are chosen, only this module is shown.");
        dosHeavy.setEnabled(single);
        dosHeavy.addActionListener(e -> openFromExtensionMenu(messages, ExtensionAttackKind.DOS_HEAVY));
        ninjaMenu.add(dosHeavy);

        JMenuItem fileRead = new JMenuItem("Internal file / metadata read");
        fileRead.setToolTipText("Single request only. After parameters are chosen, only this module is shown.");
        fileRead.setEnabled(single);
        fileRead.addActionListener(e -> openFromExtensionMenu(messages, ExtensionAttackKind.FILE_METADATA));
        ninjaMenu.add(fileRead);

        JMenuItem openRedirect = new JMenuItem("Open redirect scan");
        openRedirect.setToolTipText("Param selector → add parameters → open redirect configuration.");
        openRedirect.addActionListener(e -> openFromExtensionMenu(messages, ExtensionAttackKind.OPEN_REDIRECT));
        ninjaMenu.add(openRedirect);

        JMenuItem autoExploit = new JMenuItem("Detection Module");
        autoExploit.setToolTipText("Single request: open Param selector, then run SSRF Detection with chosen parameters.");
        autoExploit.setEnabled(single);
        autoExploit.addActionListener(e -> openFromExtensionMenu(messages, ExtensionAttackKind.AUTO_EXPLOIT));
        ninjaMenu.add(autoExploit);

        List<JMenuItem> items = new ArrayList<>(1);
        items.add(ninjaMenu);
        return items;
    }

    private void openFromExtensionMenu(IHttpRequestResponse[] messages, ExtensionAttackKind kind) {
        if (kind == ExtensionAttackKind.AUTO_EXPLOIT) {
            if (messages == null || messages.length != 1 || messages[0] == null) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Select exactly one HTTP message for Detection Module.",
                        "Ninja SSRF",
                        JOptionPane.INFORMATION_MESSAGE));
                return;
            }
            try {
                IHttpRequestResponse persisted = callbacks.saveBuffersToTempFiles(messages[0]);
                SSRFCandidate c = SSRFCandidate.fromManualMessage(persisted, helpers);
                if (c == null) {
                    SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                            "No valid HTTP request in selection.",
                            "Ninja SSRF",
                            JOptionPane.INFORMATION_MESSAGE));
                    return;
                }
                List<SSRFCandidate> sel = new ArrayList<>();
                sel.add(c);
                SwingUtilities.invokeLater(() -> {
                    openAttackTab(sel, true);
                    if (attackPanel != null) {
                        attackPanel.setActiveAttackModeAutoExploit();
                    }
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Could not load request: " + ex.getMessage(),
                        "Ninja SSRF",
                        JOptionPane.WARNING_MESSAGE));
            }
            return;
        }
        if (kind == ExtensionAttackKind.INTERNAL_PORTS
                || kind == ExtensionAttackKind.DOS_HEAVY
                || kind == ExtensionAttackKind.FILE_METADATA) {
            if (messages == null || messages.length != 1) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Select exactly one HTTP message for this attack type.",
                        "Ninja SSRF",
                        JOptionPane.INFORMATION_MESSAGE));
                return;
            }
        }

        List<SSRFCandidate> sel = new ArrayList<>();
        for (IHttpRequestResponse raw : messages) {
            if (raw == null) {
                continue;
            }
            try {
                IHttpRequestResponse persisted = callbacks.saveBuffersToTempFiles(raw);
                SSRFCandidate c = SSRFCandidate.fromManualMessage(persisted, helpers);
                if (c != null) {
                    sel.add(c);
                }
            } catch (Exception ignored) {
                // skip broken message
            }
        }
        if (sel.isEmpty()) {
            SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                    "No valid HTTP request in selection.",
                    "Ninja SSRF",
                    JOptionPane.INFORMATION_MESSAGE));
            return;
        }
        List<SSRFCandidate> selCopy = new ArrayList<>(sel);
        ExtensionAttackKind kindCopy = kind;
        SwingUtilities.invokeLater(() -> {
            openAttackTab(selCopy, true);
            if (attackPanel == null) {
                return;
            }
            switch (kindCopy) {
                case ALL:
                    attackPanel.setActiveAttackModeAll();
                    break;
                case INTERNAL_PORTS:
                    attackPanel.setActiveAttackModeInternalPorts();
                    break;
                case DOS_HEAVY:
                    attackPanel.setActiveAttackModeDosHeavy();
                    break;
                case FILE_METADATA:
                    attackPanel.setActiveAttackModeFileMetadata();
                    break;
                case OPEN_REDIRECT:
                    attackPanel.setActiveAttackModeOpenRedirect();
                    break;
                default:
                    attackPanel.setActiveAttackModeAll();
                    break;
            }
        });
    }
}
