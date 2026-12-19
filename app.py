import re
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="DataGuard AI | Auditor LGPD & DLP",
    page_icon="🛡️",
    layout="wide",
)

# Padrões de detecção de PII (Dados Pessoais e Sensíveis)
PATTERNS = {
    "CPF": {
        "regex": r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b",
        "mask": "[CPF_ANONIMIZADO]",
        "peso": 15,
        "artigo": "Art. 5º, I e Art. 46 (Dado Pessoal Identificável)",
    },
    "CNPJ": {
        "regex": r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b",
        "mask": "[CNPJ_ANONIMIZADO]",
        "peso": 5,
        "artigo": "Art. 1º (Identificação Corporativa)",
    },
    "E-mail": {
        "regex": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "mask": "[EMAIL_ANONIMIZADO]",
        "peso": 10,
        "artigo": "Art. 5º, I (Dado de Contato Pessoal)",
    },
    "Telefone": {
        "regex": r"\b(?:\+55\s?)?(?:\(?\d{2}\)?\s?)(?:9\d{4}|\d{4})-?\d{4}\b",
        "mask": "[TELEFONE_ANONIMIZADO]",
        "peso": 10,
        "artigo": "Art. 5º, I (Dado de Contato Pessoal)",
    },
    "Cartão de Crédito": {
        "regex": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
        "mask": "[CARTAO_BLOQUEADO]",
        "peso": 30,
        "artigo": "Art. 46 e PCI-DSS (Dado Financeiro Crítico)",
    },
    "Endereço IP": {
        "regex": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "mask": "[IP_MASCARADO]",
        "peso": 8,
        "artigo": "Art. 5º, I e Marco Civil da Internet",
    },
    "Chave/Token API": {
        "regex": r"\b(?:sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z-_]{35})\b",
        "mask": "[CREDENTIAL_REDACTED]",
        "peso": 35,
        "artigo": "Art. 46 (Segurança Técnica e Vazamento de Credenciais)",
    },
}


def auditar_texto(texto: str):
    if not isinstance(texto, str):
        texto = str(texto)
    texto_limpo = texto
    ocorrencias = {}
    score_bruto = 0

    for tipo, info in PATTERNS.items():
        encontrados = re.findall(info["regex"], texto_limpo)
        qtd = len(encontrados)
        ocorrencias[tipo] = qtd
        if qtd > 0:
            score_bruto += qtd * info["peso"]
            texto_limpo = re.sub(info["regex"], info["mask"], texto_limpo)

    return texto_limpo, ocorrencias, score_bruto


def calcular_nivel_risco(score: int):
    if score == 0:
        return "Seguro (Conformidade OK)", "#10B981"
    elif score <= 25:
        return "Risco Baixo", "#3B82F6"
    elif score <= 60:
        return "Risco Moderado (Atenção)", "#F59E0B"
    else:
        return "Risco Crítico (Bloqueio DLP)", "#EF4444"


def gerar_dataset_exemplo():
    dados = [
        {
            "ID_Chamado": "TK-1041",
            "Departamento": "Comercial",
            "Descricao_Log": "Cliente João Silva (CPF 123.456.789-00) solicitou alteração de limite. Contato: joao.silva@email.com / (41) 99876-5432.",
            "Status": "Aberto",
        },
        {
            "ID_Chamado": "TK-1042",
            "Departamento": "Financeiro",
            "Descricao_Log": "Falha no estorno do cartão 4532-0151-1283-0366 para a titular Maria Souza. IP de origem 192.168.10.45.",
            "Status": "Em Análise",
        },
        {
            "ID_Chamado": "TK-1043",
            "Departamento": "TI / DevOps",
            "Descricao_Log": "Deploy concluído sem exposição de variáveis de ambiente no servidor de homologação.",
            "Status": "Concluído",
        },
        {
            "ID_Chamado": "TK-1044",
            "Departamento": "Suporte",
            "Descricao_Log": "Erro na integração usando token sk-proj1234567890abcdefghijklmno reportado por ana.costa@empresa.com.br.",
            "Status": "Crítico",
        },
        {
            "ID_Chamado": "TK-1045",
            "Departamento": "Jurídico",
            "Descricao_Log": "Contrato firmado com empresa CNPJ 12.345.678/0001-99. Responsável: Carlos Lima, tel 11 98765-1234.",
            "Status": "Concluído",
        },
    ]
    return pd.DataFrame(dados)


# Sidebar
st.sidebar.title("🛡️ DataGuard AI")
st.sidebar.caption("Motor de Prevenção à Perda de Dados (DLP) & Conformidade LGPD")
modo = st.sidebar.radio(
    "Selecione o Modo de Auditoria:",
    ["📊 Auditoria de Base de Dados (CSV)", "📝 Auditoria de Texto / Logs em Tempo Real"],
)

st.sidebar.markdown("---")
st.sidebar.markdown("### 📋 Regras Monitoradas")
for nome_regra in PATTERNS.keys():
    st.sidebar.markdown(f"- **{nome_regra}**")

# Cabeçalho Principal
st.title("🛡️ DataGuard AI — Auditor de Privacidade & Conformidade LGPD")
st.markdown(
    "Detecte, classifique e anonimize automaticamente **Dados Pessoais (PII)** e **credenciais sensíveis** antes de compartilhar planilhas, logs ou alimentar modelos de Inteligência Artificial."
)

if modo == "📊 Auditoria de Base de Dados (CSV)":
    col_up1, col_up2 = st.columns([2, 1])
    with col_up1:
        fonte = st.radio(
            "Origem dos dados:",
            ["Usar Base Corporativa de Exemplo", "Fazer Upload de Arquivo CSV"],
            horizontal=True,
        )
    if fonte == "Fazer Upload de Arquivo CSV":
        arquivo = st.file_uploader("Envie um arquivo CSV para varredura LGPD", type=["csv"])
        if arquivo is not None:
            df = pd.read_csv(arquivo)
        else:
            st.info("Aguardando upload de CSV ou selecione a base de exemplo acima.")
            st.stop()
    else:
        df = gerar_dataset_exemplo()

    # Processamento de varredura em todo o DataFrame
    df_anonimizado = df.copy()
    totais_por_tipo = {k: 0 for k in PATTERNS.keys()}
    scores_linha = []
    riscos_linha = []

    for idx, row in df.iterrows():
        score_registro = 0
        for col in df.columns:
            texto_limpo, ocorrencias, score_celula = auditar_texto(row[col])
            df_anonimizado.at[idx, col] = texto_limpo
            score_registro += score_celula
            for tipo, qtd in ocorrencias.items():
                totais_por_tipo[tipo] += qtd
        scores_linha.append(score_registro)
        nivel, _ = calcular_nivel_risco(score_registro)
        riscos_linha.append(nivel)

    df_anonimizado["Score_Risco_LGPD"] = scores_linha
    df_anonimizado["Classificacao_DLP"] = riscos_linha

    total_exposicoes = sum(totais_por_tipo.values())
    registros_afetados = sum(1 for s in scores_linha if s > 0)
    score_medio = round(np.mean(scores_linha), 1) if scores_linha else 0

    # KPIs Executivos
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Registros Auditados", len(df))
    k2.metric("Registros com Exposição PII", registros_afetados)
    k3.metric("Total de Dados Sensíveis", total_exposicoes)
    k4.metric("Score Médio de Risco", f"{score_medio} pts")

    st.markdown("---")

    # Gráficos
    g1, g2 = st.columns(2)
    with g1:
        df_tipos = pd.DataFrame(
            {"Categoria": list(totais_por_tipo.keys()), "Ocorrências": list(totais_por_tipo.values())}
        )
        df_tipos = df_tipos[df_tipos["Ocorrências"] > 0]
        if not df_tipos.empty:
            fig_bar = px.bar(
                df_tipos,
                x="Categoria",
                y="Ocorrências",
                title="Distribuição de Dados Sensíveis Detectados",
                color="Ocorrências",
                color_continuous_scale="Reds",
            )
            st.plotly_chart(fig_bar, use_container_width=True)
        else:
            st.success("Nenhum dado sensível exposto encontrado na base!")

    with g2:
        df_riscos = pd.Series(riscos_linha).value_counts().reset_index()
        df_riscos.columns = ["Nível de Risco", "Quantidade"]
        fig_pie = px.pie(
            df_riscos,
            names="Nível de Risco",
            values="Quantidade",
            title="Classificação de Risco por Registro",
            hole=0.45,
        )
        st.plotly_chart(fig_pie, use_container_width=True)

    # Comparativo Antes x Depois
    tab1, tab2 = st.tabs(["🔒 Base Anonimizada (Pronta para Uso)", "⚠️ Base Original (Dados Expostos)"])
    with tab1:
        st.dataframe(df_anonimizado, use_container_width=True)
        csv_seguro = df_anonimizado.drop(columns=["Score_Risco_LGPD", "Classificacao_DLP"]).to_csv(index=False).encode("utf-8")
        st.download_button(
            label="⬇️ Baixar Base Anonimizada (.csv)",
            data=csv_seguro,
            file_name="base_segura_lgpd.csv",
            mime="text/csv",
        )
    with tab2:
        st.dataframe(df, use_container_width=True)

else:
    texto_exemplo = (
        "Log de atendimento: O cliente Roberto Almeida (CPF: 321.654.987-10) entrou em contato "
        "pelo telefone (41) 99123-4567 e e-mail roberto.almeida@provedor.com.br informando cobrança "
        "indevida no cartão 5412 7512 3412 3456 a partir do IP 172.16.254.1."
    )
    entrada = st.text_area("Cole aqui o texto, contrato, prompt ou log de sistema para auditoria:", value=texto_exemplo, height=150)

    if st.button("🔍 Executar Varredura LGPD"):
        texto_protegido, ocorrencias, score = auditar_texto(entrada)
        nivel, cor = calcular_nivel_risco(score)

        c1, c2 = st.columns([1, 2])
        with c1:
            st.markdown(f"### Classificação: **{nivel}**")
            st.metric("Pontuação de Exposição", f"{score} pts")
            for tipo, qtd in ocorrencias.items():
                if qtd > 0:
                    st.warning(f"**{tipo}:** {qtd} ocorrência(s) — *{PATTERNS[tipo]['artigo']}*")
        with c2:
            st.markdown("### ✅ Texto Higienizado e Seguro:")
            st.code(texto_protegido, language="text")

