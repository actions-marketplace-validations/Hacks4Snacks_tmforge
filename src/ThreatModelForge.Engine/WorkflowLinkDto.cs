namespace ThreatModelForge.Engine
{
    /// <summary>An explicit continuation or contextual link between declared workflows.</summary>
    public sealed class WorkflowLinkDto
    {
        /// <summary>Gets the relationship: continues-on or related-view.</summary>
        public string Kind { get; init; } = string.Empty;

        /// <summary>Gets the uniquely named destination workflow.</summary>
        public string Path { get; init; } = string.Empty;
    }
}
