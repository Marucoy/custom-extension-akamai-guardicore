# 🔐 Guardicore Dynatrace Extension

![Version](https://img.shields.io/badge/version-0.0.30-blue)
![Dynatrace](https://img.shields.io/badge/Dynatrace-1.329.0+-purple)
![Python](https://img.shields.io/badge/Python-3.10+-green)

**Extensão customizada Dynatrace Extensions 2.0 para monitoramento abrangente da plataforma Akamai Guardicore Segmentation.**

## 🎯 Visão Geral

Esta extensão monitora a plataforma **Akamai Guardicore Segmentation** através do Dynatrace, fornecendo:

- ✅ Disponibilidade de Consoles, Clusters e Agregadores
- 📊 Health Score overall e por componente  
- 👥 Agentes conectados por agregador
- 🔄 Versionamento da infraestrutura
- 📈 Taxas de crescimento anormal
- 🚨 Detecção de anomalias via Davis AI

### Cobertura

- 8 Consoles Guardicore
- 50+ Agregadores em múltiplos clusters
- 2000+ Agentes rastreados
- 20+ Métricas customizadas
- 6 Alertas Davis Anomaly Detection

## ✨ Features

### Monitoramento

- **Consoles**: Disponibilidade, versão, conectividade
- **Clusters**: Disponibilidade agregada, health score
- **Agregadores**: Status individual, latência, versão
- **Agentes**: Contagem e taxa de crescimento

### Observabilidade

- 🎯 Health Score Multi-dimensional
- 📊 Métricas de SLA
- 🔍 Detecção de Stale Components
- 📈 Análise de Tendências

## 🔧 Pré-requisitos

- Dynatrace ≥ 1.329.0
- Python ≥ 3.10
- ActiveGate com Python
- Tokens API Guardicore

## 📦 Instalação

```bash
git clone https://github.com/seu-usuario/guardicore-dynatrace-extension.git
cd guardicore-dynatrace-extension
cd extension
zip -r guardicore-extension-0.0.30.zip .
```

Upload no Dynatrace:
1. Settings → Monitoring → Monitoring technologies
2. Upload custom Extension 2.0
3. Selecione o ZIP
4. Configure endpoints e credenciais

## ⚙️ Configuração

```json
{
  "console_name": "Claro TI",
  "console_url": "https://console.guardicore.com",
  "api_token": "your-token",
  "polling_interval": 300
}
```

## 📊 Métricas Principais

| Métrica | Descrição |
|---------|-----------|
| `guardicore.aggregator.status` | Status do agregador (1=online, 0=offline) |
| `guardicore.aggregator.agents_count` | Total de agentes por agregador |
| `guardicore.healthscore.overall` | Health score geral (0-100) |
| `guardicore.availability.percentage` | Percentual de disponibilidade |

**Total**: 20+ métricas disponíveis

## 🗺️ Entidades

### Console (`guardicore:console`)
- Nome, URL, versão
- ⬇️ Contém Clusters

### Cluster (`guardicore:cluster`)  
- Nome, cluster_id, business_unit
- ⬆️ Pertence a Console
- ⬇️ Contém Aggregators

### Aggregator (`guardicore:aggregator`)
- Hostname, IP, versão, status
- ⬆️ Pertence a Cluster
- Tags: solucionador, ambiente, vertical, sistema, CMDB

## 📈 Dashboard

Dashboard multi-console incluído com:

- Overview Metrics
- Status Distribution & SLA
- Agents Monitoring  
- Health Monitoring
- Console & Cluster Details
- Version Monitoring

Arquivo: `dashboard.json`

## 🚨 Alertas

6 alertas Davis Anomaly Detection:

1. **AVAILABILITY CLUSTER** - Criticidade Crítica
2. **TAXA CRESCIMENTO ANORMAL** - Criticidade Média
3. **AGGREGATOR SEM CONTATO** - Criticidade Média
4. **AVAILABILITY AGGREGATOR** - Criticidade Alta
5. **COBERTURA INSUFICIENTE** - Criticidade Média
6. **HEALTH SCORE** - Criticidade Alta

Arquivo: `alerts/anomaly_detection.json`

## 🔍 Troubleshooting

### Extension não coleta dados

Verifique token de API:
```bash
curl -H "Authorization: Bearer TOKEN" \
  https://console.guardicore.com/api/v3.0/aggregators
```

### Métricas não aparecem

- Verificar logs ActiveGate
- Reduzir polling_interval para 300s
- Validar conectividade de rede

## 🗓️ Roadmap

### v0.0.31 (Q2 2025)
- Métricas de performance rede
- Integração Incident API
- Dashboard security insights

### v0.1.0 (Q3 2025)
- Support Guardicore Reveal
- Métricas de tráfego
- Logs integration OpenPipeline

## 📄 Licença

MIT License

## 👤 Autor

**Yamana**  


## 📚 Recursos

- [Dynatrace Extensions 2.0](https://www.dynatrace.com/support/help/extend-dynatrace/extensions20)
- [Guardicore API Docs](https://docs.guardicore.com/api/)
- [Dashboard Docs](./docs/DASHBOARD.md)
- [Alerts Docs](./docs/ALERTS.md)

---

**⭐ Estrela no GitHub se útil!**

---

<div align="center">


![Guardicore](https://img.shields.io/badge/Guardicore-blue) ![Dynatrace](https://img.shields.io/badge/Dynatrace-purple) ![Observability](https://img.shields.io/badge/Observability-green)

</div>