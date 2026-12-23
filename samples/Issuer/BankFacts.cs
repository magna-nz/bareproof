using Bareproof.Core.Rules;

/// <summary>The bank's own facts, beside the standard "over 18".</summary>
public static class BankFacts
{
    public static readonly Fact LoyalCustomer = Fact.Define(
        id: "loyal_customer",
        version: 1,
        docType: "example.bank.facts.1",
        name: "Loyal customer",
        Rule.All(
            Rule.OnOrBefore("joined", new DateOnly(2024, 12, 31)),
            Rule.IsTrue("is_active")));
}
