namespace ThreatModelForge.Engine
{
    using System.Text.Json.Serialization;

    /// <summary>The directed model identity against which a published flow reference was checked.</summary>
    public sealed class WorkflowBindingDto
    {
        /// <summary>Gets the stable source alias or element ID.</summary>
        public string Source { get; init; } = string.Empty;

        /// <summary>Gets the stable target alias or element ID.</summary>
        public string Target { get; init; } = string.Empty;

        /// <summary>Gets the owning sheet name for a paged ledger.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Sheet { get; init; }
    }
}
