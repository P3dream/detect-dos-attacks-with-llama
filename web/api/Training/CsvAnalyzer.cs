using System.Globalization;
using System.Text;

namespace GenGuardian.Api.Training;

public record ColumnMapping(string Feature, string Column);
public record ClassCount(string Label, int Rows);
public record DatasetSummary(
    int TotalRows, int InvalidRows, int DuplicateRows, int UnlabeledRows,
    List<ColumnMapping> Columns, List<string> ExtraColumns, List<ClassCount> Classes)
{
    public int ValidRows => Classes.Sum(c => c.Rows);
}

public class InvalidCsvException(string message) : Exception(message);

/// <summary>Lê um CSV no formato CICFlowMeter e conta o que a limpeza removeria.</summary>
public static class CsvAnalyzer
{
    /// <summary>Nome canônico (o do CICDDoS2019) e as variações geradas por outras versões do CICFlowMeter.</summary>
    public static readonly (string Feature, string[] Aliases)[] Features =
    [
        ("Min Packet Length", ["Packet Length Min", "pkt_len_min"]),
        ("Avg Fwd Segment Size", ["Fwd Segment Size Avg", "Fwd Seg Size Avg", "fwd_seg_size_avg"]),
        ("Flow Bytes/s", ["Flow Byts/s", "flow_byts_s"]),
        ("URG Flag Count", ["URG Flag Cnt", "urg_flag_cnt"]),
        ("Fwd Packets/s", ["Fwd Pkts/s", "fwd_pkts_s"]),
    ];

    /// <summary>Identificam quem gerou o tráfego; como feature, o modelo decoraria o atacante.</summary>
    private static readonly HashSet<string> Identifiers = new(StringComparer.OrdinalIgnoreCase)
    {
        "", "Unnamed: 0", "Flow ID", "Source IP", "Src IP", "Source Port", "Src Port", "Destination IP", "Dst IP",
        "Destination Port", "Dst Port", "Timestamp", "SimillarHTTP", "Inbound", "Label",
    };

    public static DatasetSummary Analyze(TextReader reader)
    {
        var header = Split(reader.ReadLine() ?? throw new InvalidCsvException("O arquivo está vazio."))
            .Select(h => h.Trim()).ToList();

        int IndexOf(string name) => header.FindIndex(h => h.Equals(name, StringComparison.OrdinalIgnoreCase));

        var label = IndexOf("Label");
        var mapped = Features.Select(f => (f.Feature, Index: f.Aliases.Prepend(f.Feature)
            .Select(IndexOf).FirstOrDefault(i => i >= 0, -1))).ToList();

        var missing = mapped.Where(m => m.Index < 0).Select(m => m.Feature).ToList();
        if (label < 0) missing.Add("Label");
        if (missing.Count > 0)
            throw new InvalidCsvException($"Colunas não encontradas: {string.Join(", ", missing)}.");

        int total = 0, invalid = 0, duplicate = 0, unlabeled = 0;
        var seen = new HashSet<string>();
        var classes = new Dictionary<string, int>();

        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            total++;
            var cells = Split(line);
            if (cells.Count != header.Count) { invalid++; continue; }

            var name = cells[label].Trim();
            if (name.Length == 0 || name.Equals("No Label", StringComparison.OrdinalIgnoreCase)) { unlabeled++; continue; }

            var values = new List<double>(mapped.Count);
            foreach (var m in mapped)
                if (double.TryParse(cells[m.Index], CultureInfo.InvariantCulture, out var v) && double.IsFinite(v))
                    values.Add(v);
            if (values.Count != mapped.Count) { invalid++; continue; }

            name = NormalizeLabel(name);
            if (!seen.Add(name + "|" + string.Join("|", values.Select(v => v.ToString("R", CultureInfo.InvariantCulture)))))
            {
                duplicate++;
                continue;
            }
            classes[name] = classes.GetValueOrDefault(name) + 1;
        }

        var used = mapped.Select(m => m.Index).ToHashSet();
        return new DatasetSummary(total, invalid, duplicate, unlabeled,
            mapped.Select(m => new ColumnMapping(m.Feature, header[m.Index])).ToList(),
            header.Where((h, i) => !used.Contains(i) && !Identifiers.Contains(h)).Distinct().ToList(),
            classes.OrderByDescending(c => c.Value).ThenBy(c => c.Key).Select(c => new ClassCount(c.Key, c.Value)).ToList());
    }

    /// <summary>DrDoS_LDAP → LDAP; UDP-lag → UDPLag.</summary>
    public static string NormalizeLabel(string label)
    {
        if (label.StartsWith("DrDoS_", StringComparison.OrdinalIgnoreCase)) label = label[6..];
        string[] known = ["BENIGN", "Syn", "UDP", "UDPLag"];
        var compact = label.Replace("-", "").Replace("_", "");
        return known.FirstOrDefault(k => k.Equals(compact, StringComparison.OrdinalIgnoreCase)) ?? label;
    }

    private static List<string> Split(string line)
    {
        var cells = new List<string>();
        var cell = new StringBuilder();
        var quoted = false;
        foreach (var c in line)
        {
            if (c == '"') quoted = !quoted;
            else if (c == ',' && !quoted) { cells.Add(cell.ToString()); cell.Clear(); }
            else cell.Append(c);
        }
        cells.Add(cell.ToString());
        return cells;
    }
}
