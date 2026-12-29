namespace ThreatModelForge.Engine
{
    using System.Text.Json.Serialization;

    /// <summary>Compact reviewer navigation, independent of the analysis ledger and threat register.</summary>
    public sealed class WorkflowGuideDto
    {
        /// <summary>Gets the guide format version.</summary>
        public int Version { get; init; }

        /// <summary>Gets a value indicating that the retained native state failed verification and must be reimported.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public bool Stale { get; init; }

        /// <summary>Gets the named paths in author-declared order.</summary>
        public IReadOnlyList<WorkflowPathDto> Paths { get; init; } = Array.Empty<WorkflowPathDto>();

        /// <summary>Gets the expected endpoints and sheet for each referenced stable flow ID.</summary>
        public IReadOnlyDictionary<string, WorkflowBindingDto> Bindings { get; init; } = new Dictionary<string, WorkflowBindingDto>();
    }
}
