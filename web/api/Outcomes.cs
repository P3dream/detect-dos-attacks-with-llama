using GenGuardian.Api.Domain;

namespace GenGuardian.Api;

public static class Outcomes
{
    /// <summary>
    /// Um ataque fora do treino não tem como ser acertado: ele é "sinalizado" se virar qualquer
    /// ataque, e só conta como erro se passar como BENIGN.
    /// </summary>
    public static IQueryable<Execution> WithOutcome(this IQueryable<Execution> query, string? outcome)
    {
        var trained = Experiments.Trained;
        var labeled = query.Where(e => e.TrueLabel != null && e.Predicted != null);
        return outcome switch
        {
            "correct" => labeled.Where(e => e.TrueLabel == e.Predicted),
            "flagged" => labeled.Where(e => !trained.Contains(e.TrueLabel!) && e.Predicted != "BENIGN"),
            "wrong" => labeled.Where(e => e.TrueLabel != e.Predicted
                && (trained.Contains(e.TrueLabel!) || e.Predicted == "BENIGN")),
            "error" => query.Where(e => e.Error != null),
            _ => query,
        };
    }
}
