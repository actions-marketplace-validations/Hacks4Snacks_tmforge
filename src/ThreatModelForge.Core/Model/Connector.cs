namespace ThreatModelForge.Model
{
    using System.Collections.Generic;
    using System.Runtime.Serialization;
    using ThreatModelForge.Model.Abstracts;

    /// <summary>
    /// A data flow connecting two elements on a drawing surface.
    /// </summary>
    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/ThreatModeling.Model")]
    public class Connector : LineElement
    {
        /// <summary>Gets or sets the ordered Studio route corners in page coordinates, not native MTMT handles.</summary>
        [IgnoreDataMember]
        public IReadOnlyList<(int X, int Y)>? Waypoints { get; set; }
    }
}
