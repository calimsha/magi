
# Cloud GCP Cost / Sprawl Sign-off Detail

Open when deciding whether a proof needs cost/blast-radius sign-off.

- **Compute / data-pipeline demos** — standing up Compute Engine/GKE node pools,
  Dataflow/Dataproc clusters, or Vertex AI training to *prove* a privesc bills
  immediately (worse on GPU/large types) until torn down.
- **Mass resource creation for boundary-probing** — spraying across projects/regions
  to map an Org Policy boundary; cheap individually, expensive/noisy in aggregate, can
  trip shared quotas.
- **BigQuery / GCS cost-heavy operations** — a full-table scan on a large BigQuery
  dataset, or bulk GCS export/import, generates charges surfacing next billing cycle.
