"""panoptes 대시보드 저장 객체(NDJSON) 생성 (P4-1).

Wazuh 대시보드(OpenSearch Dashboards)에 가져올 시각화 8개 + 저장 검색 2개 + 대시보드 1개를
NDJSON으로 만든다. UI 클릭 대신 파일로 관리해 재현·복원이 가능하게 한다.
8~10번은 panoptes-guard 대응 결과(룰 100400번대, panoptes-guard spec-stage2g).
guard 룰도 group panoptes에 속하므로 1·2·6·7번 패널에도 함께 집계된다.

가져오기: 대시보드 로그인 세션으로 POST /api/saved_objects/_import?overwrite=true
  (Dashboards Management → Saved objects → Import 로도 가능)

사용:
  python3 scripts/build_dashboard.py [OSD_VERSION] > wazuh/dashboard/panoptes-dashboard.ndjson
"""
import json
import sys

OSD_VERSION = sys.argv[1] if len(sys.argv) > 1 else "2.19.6"
INDEX = "wazuh-alerts-*"
BASE_QUERY = "rule.groups:panoptes"
REF = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": INDEX}]


def search_source(query):
    return json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [],
                       "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})


def vis(vid, title, vis_state, query=BASE_QUERY, description=""):
    return {"type": "visualization", "id": vid,
            "attributes": {"title": title, "description": description, "uiStateJSON": "{}", "version": 1,
                           "visState": json.dumps(vis_state),
                           "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)}},
            "references": REF}


COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def terms(aid, field, size, schema):
    return {"id": aid, "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "orderBy": "1", "order": "desc", "size": size,
                       "otherBucket": False, "otherBucketLabel": "Other",
                       "missingBucket": False, "missingBucketLabel": "Missing"}}


def axis_params(kind, horizontal=False):
    cat_pos, val_pos = ("left", "bottom") if horizontal else ("bottom", "left")
    return {"type": kind, "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": cat_pos, "show": True,
                              "style": {}, "scale": {"type": "linear"},
                              "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": val_pos,
                           "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                           "title": {"text": "Count"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                              "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
            "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [],
            "addTimeMarker": False, "labels": {"show": False},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}}


objects = []

# 1. 룰별 알림 추이
objects.append(vis("panoptes-vis-timeline", "panoptes: 룰별 알림 추이", {
    "title": "panoptes: 룰별 알림 추이", "type": "histogram",
    "aggs": [COUNT,
             {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
              "params": {"field": "timestamp", "timeRange": {"from": "now-7d", "to": "now"},
                         "useNormalizedOpenSearchInterval": True, "scaleMetricValues": False,
                         "interval": "auto", "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}},
             terms("3", "rule.id", 15, "group")],
    "params": axis_params("histogram")}))

# 2. 룰별 건수 표
objects.append(vis("panoptes-vis-rules-table", "panoptes: 룰별 건수", {
    "title": "panoptes: 룰별 건수", "type": "table",
    "aggs": [COUNT,
             {"id": "4", "enabled": True, "type": "max", "schema": "metric",
              "params": {"field": "rule.level", "customLabel": "level"}},
             terms("2", "rule.id", 30, "bucket"),
             terms("3", "rule.description", 1, "bucket")],
    "params": {"perPage": 20, "showPartialRows": False, "showMetricsAtAllLevels": False,
               "sort": {"columnIndex": None, "direction": None}, "showTotal": False,
               "totalFunc": "sum", "percentageCol": ""}}))

# 3. 출발지 상위
objects.append(vis("panoptes-vis-top-src", "panoptes: 출발지 상위 10", {
    "title": "panoptes: 출발지 상위 10", "type": "horizontal_bar",
    "aggs": [COUNT, terms("2", "data.srcip", 10, "segment")],
    "params": axis_params("horizontal_bar", horizontal=True)},
    description="정규화 필드 srcip 기준. 정규화 이전(10/28 21:06 이전) 알림은 집계에서 빠짐"))

# 4. MITRE 전술 분포
objects.append(vis("panoptes-vis-mitre", "panoptes: MITRE 전술 분포", {
    "title": "panoptes: MITRE 전술 분포", "type": "horizontal_bar",
    "aggs": [COUNT, terms("2", "rule.mitre.tactic", 10, "segment")],
    "params": axis_params("horizontal_bar", horizontal=True)}))

# 5. 차단·탐지·고위험 숫자 타일
objects.append(vis("panoptes-vis-kpi", "panoptes: 가상 패치 차단 / DLP 탐지 / 교차 상관", {
    "title": "panoptes: 가상 패치 차단 / DLP 탐지 / 교차 상관", "type": "metric",
    "aggs": [COUNT,
             {"id": "2", "enabled": True, "type": "filters", "schema": "group",
              "params": {"filters": [
                  {"input": {"query": "rule.id:(100211 or 100221)", "language": "kuery"}, "label": "가상 패치 차단"},
                  {"input": {"query": "rule.id:100220", "language": "kuery"}, "label": "DLP 탐지(차단 아님)"},
                  {"input": {"query": "rule.id:100330", "language": "kuery"}, "label": "교차 상관(WAF+잠금)"}]}}],
    "params": {"addTooltip": True, "addLegend": False, "type": "metric",
               "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                          "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                          "labels": {"show": True}, "invertColors": False,
                          "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                                    "subText": "", "fontSize": 48}}}}))

# 6. 출처별(WAF/앱) 비율
objects.append(vis("panoptes-vis-source", "panoptes: 출처별(WAF/앱)", {
    "title": "panoptes: 출처별(WAF/앱)", "type": "pie",
    "aggs": [COUNT, terms("2", "data.panoptes_source", 5, "segment")],
    "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
               "isDonut": True, "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}}}))

# 7. 고위험 알림 목록 (저장 검색)
objects.append({"type": "search", "id": "panoptes-search-high",
                "attributes": {"title": "panoptes: 고위험 알림 (level ≥ 10)", "description": "",
                               "columns": ["rule.id", "rule.level", "rule.description", "data.srcip",
                                           "data.dstuser", "data.panoptes_source"],
                               "sort": [["timestamp", "desc"]], "version": 1,
                               "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                                   "query": {"query": BASE_QUERY + " and rule.level >= 10", "language": "kuery"},
                                   "filter": [], "highlightAll": True, "version": True,
                                   "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
                "references": REF})

# 8. guard 보류·오류·차단 숫자 타일
GUARD_QUERY = "rule.groups:panoptes_guard"
objects.append(vis("panoptes-vis-guard-kpi", "guard: 보류·오류 / 자동 차단·정지", {
    "title": "guard: 보류·오류 / 자동 차단·정지", "type": "metric",
    "aggs": [COUNT,
             {"id": "2", "enabled": True, "type": "filters", "schema": "group",
              "params": {"filters": [
                  {"input": {"query": "rule.id:100403", "language": "kuery"}, "label": "상한 보류(미차단)"},
                  {"input": {"query": "rule.id:(100405 or 100406)", "language": "kuery"}, "label": "guard 오류"},
                  {"input": {"query": "rule.id:(100401 or 100402)", "language": "kuery"}, "label": "자동 차단·정지"}]}}],
    "params": {"addTooltip": True, "addLegend": False, "type": "metric",
               "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                          "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                          "labels": {"show": True}, "invertColors": False,
                          "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                                    "subText": "", "fontSize": 48}}}},
    query=GUARD_QUERY))

# 9. guard 대응 결과 추이
objects.append(vis("panoptes-vis-guard-timeline", "guard: 대응 결과 추이", {
    "title": "guard: 대응 결과 추이", "type": "histogram",
    "aggs": [COUNT,
             {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
              "params": {"field": "timestamp", "timeRange": {"from": "now-7d", "to": "now"},
                         "useNormalizedOpenSearchInterval": True, "scaleMetricValues": False,
                         "interval": "auto", "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}},
             terms("3", "rule.id", 10, "group")],
    "params": axis_params("histogram")},
    query=GUARD_QUERY))

# 10. guard 최근 대응 기록 (저장 검색)
objects.append({"type": "search", "id": "panoptes-search-guard",
                "attributes": {"title": "guard: 최근 대응 기록", "description": "",
                               "columns": ["rule.id", "rule.level", "rule.description", "data.ip",
                                           "data.account", "data.rule", "data.reason"],
                               "sort": [["timestamp", "desc"]], "version": 1,
                               "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                                   "query": {"query": GUARD_QUERY, "language": "kuery"},
                                   "filter": [], "highlightAll": True, "version": True,
                                   "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
                "references": REF})

# 대시보드 배치 (48열 그리드)
layout = [
    ("panoptes-vis-kpi", "visualization", 0, 0, 48, 7),
    ("panoptes-vis-timeline", "visualization", 0, 7, 32, 14),
    ("panoptes-vis-source", "visualization", 32, 7, 16, 14),
    ("panoptes-vis-top-src", "visualization", 0, 21, 24, 14),
    ("panoptes-vis-mitre", "visualization", 24, 21, 24, 14),
    ("panoptes-vis-rules-table", "visualization", 0, 35, 48, 18),
    ("panoptes-search-high", "search", 0, 53, 48, 20),
    ("panoptes-vis-guard-kpi", "visualization", 0, 73, 48, 7),
    ("panoptes-vis-guard-timeline", "visualization", 0, 80, 48, 14),
    ("panoptes-search-guard", "search", 0, 94, 48, 20),
]
panels, refs = [], []
for i, (oid, otype, x, y, w, h) in enumerate(layout):
    panels.append({"version": OSD_VERSION, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i + 1)},
                   "panelIndex": str(i + 1), "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
    refs.append({"name": f"panel_{i}", "type": otype, "id": oid})
objects.append({"type": "dashboard", "id": "panoptes-dashboard",
                "attributes": {"title": "panoptes-detect", "hits": 0,
                               "description": "WAF·앱 탐지 운영 보드 (P4) + guard 대응 결과 (panoptes-guard 2g)", "panelsJSON": json.dumps(panels),
                               "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                               "version": 1, "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now",
                               "refreshInterval": {"pause": True, "value": 0},
                               "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                                   {"query": {"query": "", "language": "kuery"}, "filter": []})}},
                "references": refs})

for o in objects:
    print(json.dumps(o, ensure_ascii=False))
