# ClusterHawk Cortex Analyzer

Places a public IP address on one of your ClusterHawk models and reports which cluster it fits, the kind of prediction, and the signals behind it.

## What it does

For each IP observable the analyzer:

1. Submits a prediction job for the address (`POST /api/v1/public/predict`).
2. Polls the job status (`GET /api/v1/public/jobs/{job_id}/status`) until the job completes or ends in another final status (`failed`, `cancelled`, `insufficient_data`, `model_unusable`). `pending`, `enriching`, `ready_for_gpu` and `running` mean the job is still on its way.
3. Reads the results (`GET /api/v1/public/jobs/{job_id}/results`) and reports the row for the address.

A request answered 429 or 503 is sent again after the time in `Retry-After`, up to five attempts. A status or results request that fails on the network is sent again too; a submit that fails on the network is not, so run the analyzer again. Any other error ends the analysis with the API's own message, and its request id when there is one: quote it to support.

Each address submitted spends one prediction from your plan's monthly quota.

## Prerequisites

- A ClusterHawk account on the Team plan or higher. On the Analyst plan the API answers 403.
- An active API key, generated from your Profile page. Keys expire after 90 days.
- A model to predict with: a completed training job of yours, or a prebuilt model on the Enterprise plan. `GET /api/v1/public/models` lists the ones your key can use.

## Configuration

| Parameter       | Required | Default                          | Description                                                                 |
| --------------- | -------- | -------------------------------- | --------------------------------------------------------------------------- |
| `api_key`       | Yes      |                                  | Your API key, `chawkr_` followed by 64 hex characters                       |
| `model_name`    | Yes      |                                  | Name of one of your trained models, or of a prebuilt model your plan includes |
| `base_url`      | No       | `https://clusterhawk.chawkr.com` | ClusterHawk base URL                                                        |
| `timeout`       | No       | `30`                             | Minutes to wait for the job to complete                                     |
| `poll_interval` | No       | `10`                             | Seconds between status checks                                               |
| `job_name`      | No       | `Cortex Analysis`                | Name given to the jobs in ClusterHawk, followed by a timestamp              |

A job still running when the timeout is reached keeps running; its results are in ClusterHawk when it completes.

Only public addresses are submitted. Private, loopback, link-local, shared, documentation, multicast and reserved addresses end the analysis before any request is made.

## Reading the result

Read the kind first, then the cluster and the confidence. The confidence is the share of the model's probability that went to the cluster it named. It is not the chance that the host is malicious.

| Kind (`kind`)                                    | Shown as                                   | Cluster and confidence                                                    |
| ------------------------------------------------ | ------------------------------------------ | ------------------------------------------------------------------------- |
| `confident_match`                                | Confident                                  | The cluster and its probability                                           |
| `ambiguous_diffuse`                              | Ambiguous (diffuse)                        | The leading cluster and its probability; review the candidates            |
| `ambiguous_split`                                | Ambiguous (split)                          | The leading cluster and its probability; review the candidates            |
| `out_of_distribution`                            | Scores spread, or Like unclustered hosts   | The model's best cluster and its probability; may be Fits no cluster (-1) |
| `out_of_distribution` with no cluster            | Not placed                                 | None: a Deep model could not place the host (`not_placed`)                |
| `model_uninformative`                            | No cluster favoured                        | The model's best cluster and its probability                              |
| `no_input_features`                              | No readable input                          | None                                                                      |
| `no_covered_features`                            | Not covered by this model                  | None                                                                      |
| `not_enriched`                                   | Not enriched                               | Never analyzed (-3), no confidence                                        |
| `kept_out`                                       | Honeypot                                   | Honeypot (-2), no confidence                                              |

Cluster `-1` reads "Fits no cluster", `-2` "Honeypot" and `-3` "Never analyzed". A cluster you named in ClusterHawk is shown by its name with its id.

The long report also shows, when the row carries them: the candidate clusters, the gap to the next cluster, the effective number of candidates, the labels of the cluster's training hosts, the labels this host matched, notes for the row's degraded reasons and for the model's marks, the description of the cluster for a prebuilt model, services read as another port, the signals that pulled toward and away from each candidate, and on an Advanced model the values shared with the cluster beside this host's own. The full row, as the API serves it, is in the report under `prediction`.

## Taxonomies

| Namespace     | Predicate | Value                                                 | Level  |
| ------------- | --------- | ----------------------------------------------------- | ------ |
| `ClusterHawk` | `Cluster` | The cluster's name when it has one, otherwise its id  | `info` |

There is one tag, and none when the row names no cluster. The kind and the confidence are in the long report. The level is `info`: a cluster match describes the host's scan data, not a verdict on the host.

## Artifacts

None. The report holds the cluster's values beside the host's own, so extracting observables from it would attach other hosts' data to this one.

## Support

- ClusterHawk Support: support@chawkr.com
- Documentation: https://clusterhawk.chawkr.com/docs
- API contract: https://clusterhawk.chawkr.com/openapi.json

## License

This analyzer is provided as part of the ClusterHawk platform. Please refer to your ClusterHawk subscription agreement for usage terms.
