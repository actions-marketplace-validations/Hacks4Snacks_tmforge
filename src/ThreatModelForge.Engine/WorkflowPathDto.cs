namespace ThreatModelForge.Engine
{
    using System.Text.Json.Serialization;

    /// <summary>A declared workflow, not an ordering inferred from the diagram.</summary>
    public sealed class WorkflowPathDto
    {
        /// <summary>Gets the reviewer-facing path name.</summary>
        public string Name { get; init; } = string.Empty;

        /// <summary>Gets the stable flow IDs in traversal order.</summary>
        public IReadOnlyList<string> FlowIds { get; init; } = Array.Empty<string>();

        /// <summary>Gets optional explicit links to other named paths.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<WorkflowLinkDto>? Links { get; init; }
    }
}
