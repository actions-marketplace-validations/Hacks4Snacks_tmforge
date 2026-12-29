namespace ThreatModelForge.Engine
{
    /// <summary>The two immutable snapshots to review, without merging either one.</summary>
    public sealed class ModelCompareRequestDto
    {
        /// <summary>Gets whether to include author-owned threat and model-note changes.</summary>
        public bool IncludeDecisions { get; init; }

        /// <summary>Gets the earlier model.</summary>
        public TmForgeModelDto? Baseline { get; init; }

        /// <summary>Gets the proposed model.</summary>
        public TmForgeModelDto? Proposed { get; init; }
    }
}
