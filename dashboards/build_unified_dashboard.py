#!/usr/bin/env python3
"""
Generate an OpenSearch Dashboards (Wazuh 4.x) saved-objects NDJSON for a unified
Tripwire + GhostNet alert dashboard.

- Tripwire alerts:  rule.groups: tripwire        (IDs 101000-101999)
- GhostNet alerts:  rule.groups: ghostnet*       (IDs 100200-100699)
- Unified filter:   rule.groups:tripwire or rule.groups:ghostnet*

Import via Wazuh Dashboard -> Dashboards Management -> Saved Objects -> Import.
Run:  python3 build_unified_dashboard.py   ->  tripwire-ghostnet-unified.ndjson
"""
import json

IDX = "tripwire-ghostnet-unified"            # index-pattern saved-object id
UNIFIED = "rule.groups:tripwire or rule.groups:ghostnet*"
IDX_REF = {"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
           "type": "index-pattern", "id": IDX}

def ssj(query=""):
    return json.dumps({
        "query": {"query": query, "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    })

def viz(obj_id, title, vis_state, query=UNIFIED):
    return {
        "type": "visualization", "id": obj_id,
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": ssj(query)},
        },
        "references": [IDX_REF],
    }

objs = []

# --- index pattern ---------------------------------------------------------
objs.append({
    "type": "index-pattern", "id": IDX,
    "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"},
    "references": [],
})

# --- saved search: unified ops alert feed ----------------------------------
objs.append({
    "type": "search", "id": "tg-ops-feed",
    "attributes": {
        "title": "GhostNet + Tripwire - Alert Feed",
        "description": "Unified live alert feed from both projects, newest first.",
        "hits": 0,
        "columns": ["agent.name", "rule.level", "rule.mitre.id", "rule.description", "rule.groups"],
        "sort": [["timestamp", "desc"]],
        "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": ssj(UNIFIED)},
    },
    "references": [IDX_REF],
})

# --- metric: total alerts --------------------------------------------------
objs.append(viz("tg-total", "GhostNet + Tripwire - Total Alerts", {
    "title": "Total Alerts", "type": "metric",
    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}],
    "params": {"addTooltip": True, "addLegend": False, "type": "metric",
               "metric": {"percentageMode": False, "useRanges": False,
                          "colorSchema": "Green to Red", "metricColorMode": "None",
                          "colorsRange": [{"from": 0, "to": 10000}], "labels": {"show": True},
                          "invertColors": False,
                          "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                                    "subText": "", "fontSize": 48}}},
}))

# --- pie: alerts by project (filters agg) ----------------------------------
proj_filters = {"id": "2", "enabled": True, "type": "filters", "schema": "segment",
                "params": {"filters": [
                    {"input": {"query": "rule.groups:tripwire", "language": "kuery"}, "label": "Tripwire"},
                    {"input": {"query": "rule.groups:ghostnet*", "language": "kuery"}, "label": "GhostNet"}]}}
objs.append(viz("tg-by-project", "GhostNet + Tripwire - Alerts by Project", {
    "title": "Alerts by Project", "type": "pie",
    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}, proj_filters],
    "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
               "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}},
}))

# --- pie: severity by rule.level -------------------------------------------
objs.append(viz("tg-severity", "GhostNet + Tripwire - Severity (rule.level)", {
    "title": "Severity", "type": "pie",
    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
             {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
              "params": {"field": "rule.level", "orderBy": "_key", "order": "desc", "size": 16,
                         "otherBucket": False, "missingBucket": False}}],
    "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
               "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}},
}))

# --- histogram: alerts over time split by project --------------------------
date_hist = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
             "params": {"field": "timestamp", "useNormalizedEsInterval": True, "interval": "auto",
                        "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}
objs.append(viz("tg-over-time", "GhostNet + Tripwire - Alerts Over Time", {
    "title": "Alerts Over Time", "type": "histogram",
    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
             date_hist,
             {"id": "3", "enabled": True, "type": "filters", "schema": "group",
              "params": {"filters": [
                  {"input": {"query": "rule.groups:tripwire", "language": "kuery"}, "label": "Tripwire"},
                  {"input": {"query": "rule.groups:ghostnet*", "language": "kuery"}, "label": "GhostNet"}]}}],
    "params": {"type": "histogram",
               "grid": {"categoryLines": False},
               "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom",
                                 "show": True, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100},
                                 "title": {}}],
               "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                              "show": True, "scale": {"type": "linear", "mode": "normal"},
                              "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                              "title": {"text": "Count"}}],
               "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Count", "id": "1"},
                                 "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "showCircles": True}],
               "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [], "addTimeMarker": False},
}))

def table(obj_id, title, field, size):
    return viz(obj_id, title, {
        "title": title, "type": "table",
        "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                 {"id": "2", "enabled": True, "type": "terms", "schema": "bucket",
                  "params": {"field": field, "orderBy": "1", "order": "desc", "size": size,
                             "otherBucket": False, "missingBucket": False}}],
        "params": {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
                   "showTotal": False, "totalFunc": "sum", "percentageCol": "",
                   "sort": {"columnIndex": None, "direction": None}},
    })

# --- coverage + ops tables -------------------------------------------------
objs.append(table("tg-top-agents", "GhostNet + Tripwire - Top Agents", "agent.name", 10))
objs.append(table("tg-mitre-tactic", "GhostNet + Tripwire - MITRE Tactics", "rule.mitre.tactic", 14))
objs.append(table("tg-mitre-technique", "GhostNet + Tripwire - MITRE Techniques", "rule.mitre.technique", 25))

# --- dashboard -------------------------------------------------------------
# grid: 48 columns wide
panels = [
    ("tg-total",           {"x": 0,  "y": 0,  "w": 10, "h": 8}),
    ("tg-by-project",      {"x": 10, "y": 0,  "w": 19, "h": 8}),
    ("tg-severity",        {"x": 29, "y": 0,  "w": 19, "h": 8}),
    ("tg-over-time",       {"x": 0,  "y": 8,  "w": 48, "h": 12}),
    ("tg-mitre-tactic",    {"x": 0,  "y": 20, "w": 24, "h": 14}),
    ("tg-mitre-technique", {"x": 24, "y": 20, "w": 24, "h": 14}),
    ("tg-top-agents",      {"x": 0,  "y": 34, "w": 16, "h": 14}),
    ("tg-ops-feed",        {"x": 16, "y": 34, "w": 32, "h": 14}),
]
panels_json, refs = [], []
for i, (vid, g) in enumerate(panels, start=1):
    pname = f"panel_{i}"
    gd = dict(g); gd["i"] = str(i)
    panels_json.append({"version": "2.11.0", "gridData": {**gd}, "panelIndex": str(i),
                        "embeddableConfig": {}, "panelRefName": pname})
    otype = "search" if vid == "tg-ops-feed" else "visualization"
    refs.append({"name": pname, "type": otype, "id": vid})

objs.append({
    "type": "dashboard", "id": "tripwire-ghostnet-unified-dashboard",
    "attributes": {
        "title": "GhostNet + Tripwire - Unified Alert Dashboard",
        "description": "Unified ops + ATT&CK coverage view across Tripwire (host detection) "
                       "and GhostNet (network anomaly) alerts.",
        "panelsJSON": json.dumps(panels_json),
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "version": 1, "timeRestore": False,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": []})},
    },
    "references": refs,
})

with open("tripwire-ghostnet-unified.ndjson", "w", encoding="utf-8") as f:
    for o in objs:
        f.write(json.dumps(o) + "\n")

print(f"wrote tripwire-ghostnet-unified.ndjson  ({len(objs)} saved objects)")
for o in objs:
    print(f"  - {o['type']:14} {o['id']}")
