import ipaddress

import requests

REQUEST_TIMEOUT = 5

# O AbuseIPDB recomenda agir a partir de 75% de confiança
HIGH_ABUSE_CONFIDENCE = 75
HIGH_VIRUSTOTAL_DETECTIONS = 3


class ThreatIntelligence:
    """Consulta a reputação de IPs em fontes externas"""

    def __init__(self, config):
        self.config = config

    def check_virustotal(self, ip):
        """Consulta o VirusTotal. Em caso de falha, devolve {"error": motivo}"""
        data = self._query(ip, f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                           "x-apikey", self.config.vt_api_key)
        if "error" in data:
            return data
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {name: stats.get(name, 0) for name in ("malicious", "suspicious", "harmless", "undetected")}

    def check_abuseipdb(self, ip):
        """Consulta o AbuseIPDB. Em caso de falha, devolve {"error": motivo}"""
        data = self._query(ip, "https://api.abuseipdb.com/api/v2/check", "Key", self.config.abuse_ipdb_key,
                           {"ipAddress": ip, "maxAgeInDays": 90})
        if "error" in data:
            return data
        report = data.get("data", {})
        return {
            "abuse_confidence_score": report.get("abuseConfidenceScore", 0),
            "total_reports": report.get("totalReports", 0),
            "last_reported_at": report.get("lastReportedAt"),
        }

    def _query(self, ip, url, key_header, key, params=None):
        if not ipaddress.ip_address(ip).is_global:
            return {"error": "IP da rede local ou reservado: não tem reputação pública"}
        if not key:
            return {"error": "chave não configurada no .env"}
        try:
            response = requests.get(url, headers={"Accept": "application/json", key_header: key},
                                    params=params, timeout=REQUEST_TIMEOUT)
            if response.status_code == 200:
                return response.json()
        except requests.RequestException as e:
            return {"error": f"sem resposta ({type(e).__name__})"}
        reasons = {401: "chave recusada", 403: "chave recusada", 429: "limite de consultas atingido"}
        return {"error": reasons.get(response.status_code, f"erro HTTP {response.status_code}")}

    def analyze_threat_intelligence(self, virustotal, abuseipdb):
        """Resume as consultas em um nível. Sem nenhuma resposta o nível é SEM DADOS, e não BAIXO"""
        detections = virustotal.get("malicious")
        confidence = abuseipdb.get("abuse_confidence_score")
        if detections is None and confidence is None:
            return "SEM DADOS"
        if (confidence or 0) >= HIGH_ABUSE_CONFIDENCE or (detections or 0) >= HIGH_VIRUSTOTAL_DETECTIONS:
            return "ALTO"
        if (confidence or 0) >= 25 or (detections or 0) >= 1:
            return "MÉDIO"
        return "BAIXO"
