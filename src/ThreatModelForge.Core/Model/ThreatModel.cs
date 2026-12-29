namespace ThreatModelForge.Model
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.Serialization;
    using ThreatModelForge.KnowledgeBase;

    /// <summary>
    /// An in-memory Threat Modeling Tool document (<c>.tm7</c>). Reads and writes byte-for-byte
    /// compatible files with <see cref="DataContractSerializer"/> over the model graph.
    /// </summary>
    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/ThreatModeling.Model")]
    public class ThreatModel
    {
        // The Microsoft Threat Modeling Tool stamps every .tm7 with a document-format version (not an
        // application version). Current MTMT releases write "4.3", and the tool refuses to open a file
        // whose version it does not recognize, so freshly authored models are normalized to this value.
        private const string Tm7DocumentVersion = "4.3";
        private const string DrawingSurfaceTypeId = "DRAWINGSURFACE";

        private static readonly DataContractSerializer Serializer = CreateSerializer();

        private DrawingSurfaceModelList? drawingSurfaceList;
        private List<Note>? notes;
        private Dictionary<string, Threat>? allThreats;
        private List<Validation>? validations;

        /// <summary>Gets the diagrams that make up this model.</summary>
        [DataMember(IsRequired = true, Name = "DrawingSurfaceList", Order = 1)]
        public DrawingSurfaceModelList DrawingSurfaceList => this.drawingSurfaceList ??= new DrawingSurfaceModelList();

        /// <summary>Gets or sets the system metadata.</summary>
        [DataMember(Name = "MetaInformation", Order = 2)]
        public MetaInformation? MetaInformation { get; set; }

        /// <summary>Gets the notes recorded against this model.</summary>
        [DataMember(Name = "Notes", Order = 4)]
        public List<Note> Notes => this.notes ??= new List<Note>();

        /// <summary>Gets every threat instance, keyed by its composite instance key.</summary>
        public Dictionary<string, Threat> AllThreatsDictionary =>
            this.allThreats ??= new Dictionary<string, Threat>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Gets or sets a value indicating whether threat generation is enabled for this model.</summary>
        [DataMember(Name = "ThreatGenerationEnabled", Order = 6)]
        public bool? ThreatGenerationEnabled { get; set; }

        /// <summary>Gets the validation results stored with this model.</summary>
        [DataMember(Name = "Validations", Order = 7)]
        public List<Validation> Validations => this.validations ??= new List<Validation>();

        /// <summary>Gets or sets the file-format version string.</summary>
        [DataMember(Name = "Version", Order = 8)]
        public string? Version { get; set; }

        /// <summary>Gets or sets the embedded knowledge base, if any.</summary>
        [DataMember(Name = "KnowledgeBase", Order = 9)]
        public KnowledgeBaseData? KnowledgeBase { get; set; }

        /// <summary>Gets or sets the profile data, if any.</summary>
        [DataMember(Name = "Profile", Order = 10)]
        public ProfileData? Profile { get; set; }

        [DataMember(Name = "ThreatInstances", Order = 5)]
        private Dictionary<string, Threat> SerializedThreatInstances
        {
            get
            {
                Dictionary<string, Threat> instances = new Dictionary<string, Threat>(StringComparer.OrdinalIgnoreCase);
                foreach (KeyValuePair<string, Threat> entry in this.AllThreatsDictionary)
                {
                    Threat threat = entry.Value;
                    bool project = string.Equals(entry.Key, threat.RegisterId, StringComparison.OrdinalIgnoreCase);
                    instances.Add(project ? threat.NativeKey : entry.Key, project ? threat.ForNativeInteraction(entry.Key) : threat);
                }

                return instances;
            }

            set
            {
                foreach (KeyValuePair<string, Threat> entry in value)
                {
                    Threat threat = entry.Value;
                    string key = entry.Key;
                    if (threat.RegisterId is string id && string.Equals(key, threat.NativeKey, StringComparison.OrdinalIgnoreCase))
                    {
                        key = id;
                        if (string.Equals(threat.InteractionKey, threat.NativeInteractionKey, StringComparison.OrdinalIgnoreCase))
                        {
                            threat.InteractionKey = id;
                        }
                    }

                    this.AllThreatsDictionary.Add(key, threat);
                }
            }
        }

        /// <summary>
        /// Loads a threat model from a <c>.tm7</c> file.
        /// </summary>
        /// <param name="path">The file path.</param>
        /// <returns>The loaded <see cref="ThreatModel"/>.</returns>
        public static ThreatModel Load(string path)
        {
            using Stream stream = new FileStream(path, FileMode.Open, FileAccess.Read);
            return Load(stream);
        }

        /// <summary>
        /// Loads a threat model from a stream.
        /// </summary>
        /// <param name="stream">The source stream.</param>
        /// <returns>The loaded <see cref="ThreatModel"/>.</returns>
        public static ThreatModel Load(Stream stream)
        {
            return (ThreatModel)Serializer.ReadObject(stream);
        }

        /// <summary>
        /// Saves this model to a <c>.tm7</c> file.
        /// </summary>
        /// <param name="path">The destination path.</param>
        public void Save(string path)
        {
            using Stream stream = new FileStream(path, FileMode.Create, FileAccess.Write);
            this.Save(stream);
        }

        /// <summary>
        /// Saves this model to a stream.
        /// </summary>
        /// <param name="stream">The destination stream.</param>
        public void Save(Stream stream)
        {
            this.EnsureToolScaffolding();
            Serializer.WriteObject(stream, this);
        }

        private static DataContractSerializer CreateSerializer()
        {
            Type[] knownTypes =
            {
                typeof(DisplayAttribute),
                typeof(Connector),
                typeof(LineBoundary),
                typeof(BorderBoundary),
                typeof(StencilEllipse),
                typeof(StencilParallelLines),
                typeof(StencilRectangle),
                typeof(string[]),
            };

            return new DataContractSerializer(typeof(ThreatModel), knownTypes);
        }

        private static void EnsureSurfaceName(DrawingSurfaceModel surface)
        {
            // The Microsoft Threat Modeling Tool binds a surface's displayed name to a "Name" display
            // property, not to the serialized Header field. A freshly authored surface only has the
            // Header, so mirror it into a Name property (matching how elements are named) — otherwise
            // the tool shows the generic fallback "Diagram" for the page.
            foreach (object property in surface.Properties.Where(property => property is StringDisplayAttribute named &&
                string.Equals(named.DisplayName, "Name", StringComparison.Ordinal)))
            {
                return;
            }

            surface.Properties.Add(new StringDisplayAttribute
            {
                Name = "Name",
                DisplayName = "Name",
                Value = surface.Header ?? string.Empty,
            });
        }

        /// <summary>
        /// Populates the document-level members that the Microsoft Threat Modeling Tool reads without
        /// a null guard when it opens a <c>.tm7</c> file. Values already present (for example, from a
        /// loaded file) are preserved; only members a freshly authored model leaves unset are filled,
        /// so this is a no-op on the second and subsequent saves.
        /// </summary>
        private void EnsureToolScaffolding()
        {
            MetaInformation meta = this.MetaInformation ??= new MetaInformation();
            meta.ThreatModelName ??= string.Empty;
            meta.Owner ??= string.Empty;
            meta.Contributors ??= string.Empty;
            meta.Reviewer ??= string.Empty;
            meta.HighLevelSystemDescription ??= string.Empty;
            meta.Assumptions ??= string.Empty;
            meta.ExternalDependencies ??= string.Empty;

            this.Profile ??= new ProfileData { PromptedKb = new KbVersions() };

            if (string.IsNullOrEmpty(this.Version) || this.Version == "1.0")
            {
                this.Version = Tm7DocumentVersion;
            }

            foreach (DrawingSurfaceModel surface in this.DrawingSurfaceList)
            {
                surface.TypeId ??= DrawingSurfaceTypeId;
                surface.GenericTypeId ??= DrawingSurfaceTypeId;
                EnsureSurfaceName(surface);
            }
        }
    }
}
