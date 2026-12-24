# Grafana

Dashboards, folders, alerts and annotations, plus queries to Prometheus and Loki.

| | Operations |
| --- | --- |
| Read, on from the start | `grafana_search_dashboards`, `grafana_get_dashboard`, `grafana_list_folders`, `grafana_list_datasources`, `grafana_list_alerts`, `grafana_list_alert_rules`, `grafana_list_annotations`, `grafana_query_prometheus`, `grafana_query_prometheus_range`, `grafana_query_loki_range` |
| Write, needs a grant | `grafana/create_annotation`, `grafana/update_annotation`, `grafana/create_folder` |
| Destructive, needs a grant by name | `grafana/delete_annotation` |

## Set up

```sh
packs/install.sh grafana my-collar
cat > my-collar/keys/grafana.key    # paste the token, press Enter, then Ctrl-D
collar call --config my-collar/collar.json grafana_list_folders
```

Set `origin` in `my-collar/grafana.catalog.json` to your Grafana address. On a private
network, also add `"allow_private": true`. The token belongs to a
[service account](https://grafana.com/docs/grafana/latest/administration/service-accounts/). The *Viewer* role covers most reads, and annotations and
folders need *Editor*.

## Allow writes

The starter policy reads and changes nothing. In `my-collar/policy.json`, add one line
to the agent:

```json
"service_writes": ["grafana"]
```

`"grafana"` allows every write above. To allow less, name single operations:
`"grafana/create_annotation"`. A destructive operation always needs its own name, such as `"grafana/delete_annotation"`.
The change works at once, and every write leaves a receipt.

## Good to know

- The three query tools go through the Grafana data source proxy, so they need no Prometheus or Loki login of their own. Get the `datasource` UID from `grafana_list_datasources`, which can need more than *Viewer*.
- A read of a data source can run any query the source accepts. Put costly sources out of reach of the service account.
- Grafana's API description marks its folder, dashboard and alert rule endpoints as deprecated in favor of `/apis`. They are still in the description that we checked in December 2026.
- Plain HTTP does not work with a token. Put Grafana behind HTTPS.
