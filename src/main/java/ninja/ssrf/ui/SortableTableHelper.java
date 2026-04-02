package ninja.ssrf.ui;

import javax.swing.JTable;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableModel;
import javax.swing.table.TableRowSorter;
import java.awt.Component;
import java.util.Collections;
import java.util.Comparator;

/**
 * Enables column-header sorting with a default order (typically newest-first via a sequence column).
 */
public final class SortableTableHelper {

    private SortableTableHelper() {}

    /**
     * View row index → model row index. Returns -1 if invalid.
     */
    public static int viewToModel(JTable table, int viewRow) {
        if (viewRow < 0 || table == null) {
            return -1;
        }
        RowSorter<? extends TableModel> rs = table.getRowSorter();
        if (rs == null) {
            return viewRow;
        }
        return table.convertRowIndexToModel(viewRow);
    }

    /**
     * All selected view rows → model indices (for multi-select).
     */
    public static int[] viewSelectionToModel(JTable table, int[] viewRows) {
        if (viewRows == null || viewRows.length == 0 || table == null) {
            return new int[0];
        }
        RowSorter<? extends TableModel> rs = table.getRowSorter();
        if (rs == null) {
            return viewRows.clone();
        }
        int[] out = new int[viewRows.length];
        for (int i = 0; i < viewRows.length; i++) {
            out[i] = table.convertRowIndexToModel(viewRows[i]);
        }
        return out;
    }

    public static TableRowSorter<TableModel> install(JTable table, int defaultModelColumn, SortOrder order) {
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(table.getModel());
        table.setRowSorter(sorter);
        sorter.setSortKeys(Collections.singletonList(new RowSorter.SortKey(defaultModelColumn, order)));
        return sorter;
    }

    public static void setComparator(TableRowSorter<TableModel> sorter, int modelColumn,
                                     Comparator<Object> comparator) {
        if (sorter != null) {
            sorter.setComparator(modelColumn, comparator);
        }
    }

    public static void refreshSort(JTable table) {
        RowSorter<? extends TableModel> rs = table != null ? table.getRowSorter() : null;
        if (rs instanceof TableRowSorter) {
            ((TableRowSorter<?>) rs).sort();
        }
    }

    /**
     * Hides a model column in the view (used for sort-only sequence column at end).
     */
    public static void hideModelColumn(JTable table, int viewColumnIndex) {
        if (table == null || viewColumnIndex < 0) {
            return;
        }
        TableColumn col = table.getColumnModel().getColumn(viewColumnIndex);
        col.setMinWidth(0);
        col.setMaxWidth(0);
        col.setPreferredWidth(0);
        col.setResizable(false);
    }

    /**
     * Renders column as 1-based position in the current (sorted) view.
     * <p>
     * The model cell often holds a sort key (e.g. {@link Long}); {@link DefaultTableCellRenderer} calls
     * {@link #setValue} during/after layout, which would overwrite the label with that key. We ignore the
     * model value so the displayed number always tracks the view row after any sort.
     */
    public static DefaultTableCellRenderer newViewRowNumberRenderer() {
        return new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                           boolean hasFocus, int row, int column) {
                super.getTableCellRendererComponent(table, "", isSelected, hasFocus, row, column);
                if (row >= 0 && table != null && row < table.getRowCount()) {
                    setText(Integer.toString(row + 1));
                } else {
                    setText("");
                }
                return this;
            }

            @Override
            protected void setValue(Object val) {
                // Do not paint sort-key / id from the model; position is set in getTableCellRendererComponent.
            }
        };
    }
}
