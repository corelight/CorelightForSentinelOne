# SentinelOne Dashboards for Singularity Operations Center

## Overview
This guide will help you set up and utilize SentinelOne Dashboards, which offer powerful data insights for monitoring and analyzing your network traffic. Whether you're a security analyst, network administrator, or IT professional, these dashboards will help you easily visualize and track your network's security status.

Corelight data can be brought into the SentinelOne Singularity Data Lake in two ways, and this repository provides a matching set of dashboards for each:

- **Option A: Observo Pipeline (OCSF) (Recommended)** – Corelight logs are sent through an Observo pipeline, which converts them to OCSF format before forwarding them to SentinelOne.
- **Option B: Native Parsers** – Corelight logs are ingested directly into SentinelOne and parsed by the SentinelOne native parsers present in this repository.

---

## Choose Your Ingestion Path

| | Option A: Observo Pipeline (OCSF) (Recommended) | Option B: Native Parsers |
|---|---|---|
| **How data flows** | Corelight → Observo (converts the data to OCSF) → SentinelOne | Corelight → SentinelOne (parsed by SentinelOne native parsers) |
| **What you need** | Singularity Operations Center access; an Observo pipeline created from **Data Pipelines** in the SentinelOne console | Singularity Operations Center access; the parsers in [`parsers/`](parsers/); a SentinelOne API key |
| **Dashboards to import** | **Dashboard Library** in the SentinelOne console | [`dashboards/native-legacy/`](dashboards/native-legacy/) |
| **Lookup files** | Required – [`lookups/`](lookups/) | Required – [`lookups/`](lookups/) |
| **Data Ingestion Setup steps** | [Option A: Observo Pipeline (OCSF)](#option-a-observo-pipeline-ocsf-recommended) | [Option B: Native Parsers](#option-b-native-parsers) |

---

## Repository Contents

| Folder | Used by | Description |
|---|---|---|
| [`observo-lua-script/`](observo-lua-script/) | Option A | `corelight_sentinelone_observo_lua_script.lua` – converts Corelight events to OCSF 1.8.0. |
| [`parsers/`](parsers/) | Option B | SentinelOne native parsers for each Corelight log type, plus the `corelight-generic` parser to parse common fields from different types of logs. |
| [`dashboards/observo-ocsf/`](dashboards/observo-ocsf/) | Option A | Dashboard JSON files built on the OCSF fields, for manual import. The same dashboards are also available in the SentinelOne **Dashboard Library**. |
| [`dashboards/native-legacy/`](dashboards/native-legacy/) | Option B | Dashboard files built on the native parser fields. |
| [`lookups/`](lookups/) | Both | Lookup (configuration) files used by the dashboards. |


---

## Installation and Configuration

Complete the steps for **one** of the options below for data parsing and ingestion, then [configure the lookup files](#configure-lookup-files) and [deploy the dashboards](#deploy-dashboards).

> **Data Aggregation:** If Corelight Data Aggregation is enabled, export either `conn` or `conn_agg` to SentinelOne, not both. Sending both counts the same traffic twice in byte totals.

### Option A: Observo Pipeline (OCSF) (Recommended)

**Note:** Follow these steps only if you use the Observo pipeline for data parsing and ingestion.

#### Setting up Observo Pipeline

**Step 1:** In the SentinelOne console, click **Data Pipelines** in the top menu. Observo opens in a new tab.

<img width="1918" height="985" alt="observo-1" src="https://github.com/user-attachments/assets/01a0ea4c-df3b-487a-b8a9-ab1f5da49a4f" />

**Step 2:** In the left sidebar, select **Pipelines**.

**Important:** Make sure the correct site is selected in the left sidebar. This is the site where the data will be ingested.

<img width="1918" height="982" alt="observo-2" src="https://github.com/user-attachments/assets/f96c418d-cd24-4929-b6a1-bd8f2ba2e9df" />

**Step 3:** In the top right corner, click **Add New**, then select **Integration**. The page to set up the source opens.

<img width="1918" height="978" alt="observo-3" src="https://github.com/user-attachments/assets/4a75f879-0aa2-4db3-afe9-814c89f2cd26" />

**Step 4:** For **Source type**, select **Corelight**, and enter any name you like for the source.

**Step 5:** For **Internal Socket Address**, use the suggested default port or enter your preferred port, and click **Use**.

**Note:** Remember this port. The Sensor sends data to the pipeline on this port, so it must be allowed in your firewall.

<img width="1918" height="985" alt="observo-4" src="https://github.com/user-attachments/assets/2588d809-4af0-4ecf-87c8-a689b4cbc49f" />

**Step 6:** Click **Install** in the bottom right corner. The full pipeline is created and deployed automatically.

<img width="1918" height="982" alt="observo-5" src="https://github.com/user-attachments/assets/1ab6dfd8-98ad-4ac9-82de-2a8ce20f3df5" />

**Step 7:** Click the new pipeline. You will see its parts, such as the source, the OCSF serializer, and the destination.

<img width="1918" height="982" alt="observo-6" src="https://github.com/user-attachments/assets/31149370-a864-4db1-a18d-80d8ce64493b" />

**Step 8:** Click the first block, the **Source**, and copy these two values. You need them in the [Data Collection](#data-collection) section below:
- **Push Source Endpoint:** It looks like `https://ingest.<your-region>.sentinelone.net/services/collector/`. In the Sensor, enter only the first part as the API URL: `https://ingest.<your-region>.sentinelone.net`
- **Valid Authorization Tokens:** Use this value as the Token in the Sensor.

<img width="1398" height="823" alt="observo-7" src="https://github.com/user-attachments/assets/9a07cf91-59cf-4c1f-84d1-2dabe7d6355c" />

#### Data Collection

To send the Corelight data to the Observo pipeline, set up the SentinelOne exporter or the generic HEC exporter in the Corelight Sensor.

**Step 1:** In the Sensor UI or Fleet Manager, navigate to **Exporters** | **Dynamic** | **HEC** or **SentinelOne Exporter**.

**Step 2:** Click **Add Connection** and configure the following:
- **Name:** `SentinelOne_Exporter`
- **API URL:** Enter only the first part of the **Push Source Endpoint** you copied, without the path. Example: `https://ingest.<your-region>.sentinelone.net`. Do not add `/services/collector/` or any other path.
- **Token:** The **Valid Authorization Tokens** value you copied.
- **Index:** Enter `NA` or any name you like (SentinelOne ignores this, but the Sensor requires a value).
- **Source Type:** Not needed. Leave it as it is.

**Step 3:** Under **Advanced Settings**, enable **GZIP Compression** and set **Batch Max Events** to `500`.

**Step 4:** Click **Done** and **Apply Changes**.

---

### Option B: Native Parsers

#### Installing Parsers through Marketplace

To install the parsers from the Marketplace, follow these steps:

**Step 1:** In the SentinelOne console, navigate to **Marketplace** (top right menu).

**Step 2:** Search for **Corelight** and select the **Corelight Zeek Network Security Monitor** application.

**Step 3:** Click **Install**.

**Note:** The Marketplace app installs parsers for four default log types only. To add parsers for other log types, or to install the parsers from GitHub instead, follow the steps in the sections below.

---


#### Installing Parsers through GitHub Repository

To install the parsers from the GitHub repository, follow these steps:

**Step 1:** In the Singularity Operations Center, go to **Policy and Settings** in the bottom left corner.

![image](https://github.com/user-attachments/assets/e2009b46-1810-47ce-87ba-26a770b5e89b)

**Step 2:** In Policy and Settings, search for **Parsers**. You will see it in the **Products** section.

![image](https://github.com/user-attachments/assets/fd85477b-90f4-4f2b-8a41-aee8958c41e7)

**Step 3:** Click **Parsers**. You will see the list of built-in and custom parsers.

![image](https://github.com/user-attachments/assets/f7418727-fce8-421a-bfe3-d2e7835dbe0e)

**Step 4:** To add a new parser, click the **Add parser** button in the top right corner. In the prompt, enter the parser name (use the same name as the file in the [parsers](parsers/) folder) and click **OK** to create the parser.

![image](https://github.com/user-attachments/assets/4666912d-27fd-49de-86ab-d2361109ed7c)

![image](https://github.com/user-attachments/assets/3818b586-1d2a-4008-b320-1b56d2b9d8f9)

**Step 5:** Go to the [parsers](parsers/) folder, open the file for that log type, and copy its code. Delete the existing code in the new parser and paste the copied code in the highlighted section below.

![image](https://github.com/user-attachments/assets/bc6a4d58-0e23-4b89-9593-2a59671616a5)

**Step 6:** Click **Save File**. The parser is added, and you can see it in the **Parsers** section.

![image](https://github.com/user-attachments/assets/72e732a9-0013-4e8b-99ee-a5f3c4e2d056)

![image](https://github.com/user-attachments/assets/85210de1-2c97-4b8b-a586-857f9d05894c)


#### Configuring and Adding a generic parser

**Note:** SentinelOne currently supports 43 Corelight log parsers with common field parsing. If you want to add a parser for a log type that is not in the list, or you want to set up a single parser with common field parsing, follow the steps below.

**How to use the generic parser**

To use the generic parser, first complete steps 1 to 4 from the [Installing Parsers through GitHub Repository](#installing-parsers-through-github-repository) section, using the parser name `corelight-generic`, and then follow the step below.

Copy the code from the [corelight-generic](parsers/corelight-generic) file. Delete the existing code in the new parser, paste the copied code, and save the parser.

![image](https://github.com/user-attachments/assets/8a022840-4463-4c8b-9f37-f3a371ca1c56)

#### Creating an API Key

The Sensor needs a write API key to send data to SentinelOne.

**Step 1:** In the SentinelOne console, navigate to **Policies and settings** (bottom left menu) | **API keys** | **Log Access Keys**.

**Step 2:** Click **New Key**, and then from the dropdown select **New Write Key**.

**Step 3:** Enter a descriptive name (for example, `Corelight_Ingest_User`) and click **Save**.

**Step 4:** Copy the write token. You need it as the Token in the [Data Collection](#data-collection-1) section below. You can copy it again later from the same page.

**Important:** Make sure your account has the necessary scope and a role (such as Data Ingest) that allows log ingestion.

#### Data Collection

To send the Corelight data to SentinelOne, set up the SentinelOne exporter or the generic HEC exporter in the Corelight Sensor.

**Step 1:** In the Sensor UI or Fleet Manager, navigate to **Exporters** | **Dynamic** | **HEC** or **SentinelOne Exporter**.

**Step 2:** Click **Add Connection** and configure the following:
- **Name:** `SentinelOne_Exporter`
- **API URL:** Always enter the full URL, including the path. Example: `https://<your-tenant>.sentinelone.net/services/collector/event`
- **Token:** The write token you created in the [Creating an API Key](#creating-an-api-key) section.
- **Index:** Enter `NA` or any name you like (SentinelOne ignores this, but the Sensor requires a value).
- **Source Type:** Use the value that matches how you set up the parsers:
  - Parsers installed from the Marketplace: `corelight-$LOG`
  - Parsers created from the [GitHub repository](#installing-parsers-through-github-repository): `corelight-$LOG-dev`
  - Generic parser: `corelight-generic`

**Step 3:** Under **Advanced Settings**, enable **GZIP Compression** and set **Batch Max Events** to `500`.

**Step 4:** Click **Done** and **Apply Changes**.

**Note:** For more details, refer to the SentinelOne documentation: Singularity Marketplace → Marketplace Ingestion Integrations → Corelight Zeek Network Security Parser Integration with SentinelOne.

---

### Configure Lookup Files
To populate the dashboards, you need to add some configuration files (lookup files). These steps are the same for Option A and Option B.

**Step 1:** In the Singularity Operations Center, go to **Policy and Settings** in the bottom left corner.

![image](https://github.com/user-attachments/assets/4c772c40-4bb1-4bdb-9be4-59a23ae82852)

**Step 2:** In Policy and Settings, search for **Configuration Files**. You will see it in the **Products** section.

![image](https://github.com/user-attachments/assets/da163560-a414-4570-8d5d-ef66742f3361)

**Step 3:** Open **Configuration Files**. You will see the list of configuration files.

![image](https://github.com/user-attachments/assets/47df9ea5-3062-40cb-a144-b9dd6a02434b)

**Step 4:** Click **New File** and create a file for each file in the [lookups](lookups/) folder. Use the same file name, and add `/datatables/` at the beginning. For example, for `networks.csv`, enter the name `/datatables/networks.csv`.

<img width="659" height="372" alt="Create Lookup Files step 4" src="https://github.com/user-attachments/assets/d272b6c0-f60a-4bc7-acc8-bf91cde79b30" />

<img width="1340" height="502" alt="image" src="https://github.com/user-attachments/assets/67308f43-b352-41af-9e72-9c04a3d9d00d" />

**Step 5:** Copy the content of each lookup file from the repository into the matching new file, and save each file.

<img width="1315" height="581" alt="Copy lookup content" src="https://github.com/user-attachments/assets/c118b9dc-20af-414f-9d28-01d5870a2c8d" />

After you complete these steps, all the lookup files are created.

---

## Deploy Dashboards

Follow the steps for the option you selected for data ingestion.

### Option A: Add Dashboards from the Dashboard Library (for Observo Pipeline)

1. Open the SentinelOne console.
2. In the left sidebar, click **Dashboards**.
3. Select the **Custom Dashboards** tab.
4. In the top right corner, click **Dashboard Library**.
5. Search for the dashboard name (for example, **Data Explorer**). The dashboard template appears.
6. Click **Add from template**. The dashboard is added to the **Custom Dashboards** section.

   <img width="1918" height="977" alt="observo-8" src="https://github.com/user-attachments/assets/8dfe5635-a9c7-4175-997e-c5350785e21c" />

**Note:** The Option A dashboard JSON files are also available in the [`dashboards/observo-ocsf`](dashboards/observo-ocsf/) folder. If you prefer, you can import them manually with the same steps as Option B.

### Option B: Deploy Dashboards from the GitHub Repository (for Native Parsers)

Use the dashboard files from the [`dashboards/native-legacy`](dashboards/native-legacy/) folder, and follow these steps:

#### Step 1: Log into Singularity Operations Center

1. Open your web browser and go to the Singularity Operations Center login page.
2. Enter your login credentials (username and password).
3. Click **Login** to enter the platform.

#### Step 2: Access the Dashboards Section

1. Once you're logged in, find the **Dashboards** section in the navigation menu. This section allows you to manage and view all the available dashboards.
2. Click **Dashboards** to proceed.

   ![image](https://github.com/user-attachments/assets/b7cdc446-17f0-4018-9df1-fb787b3433f9)

#### Step 3: Select Your Scope and Site

1. Select Your Scope: In the top-left corner, select your scope (the network or connection environment you want to monitor).

2. Select Your Site: After selecting the scope, choose the site where you want to analyze the data.

   ![image](https://github.com/user-attachments/assets/7b437b9f-82cf-451f-bb97-282c30305c8d)

#### Step 4: Navigate to the Custom Dashboards Section

1. After selecting the site, go to the **Custom Dashboards** section. You will see a list of existing dashboards.

   <img width="825" height="150" alt="image" src="https://github.com/user-attachments/assets/7137cd68-82c0-4765-bd6c-1d00d08be58f" />
   <img width="1276" height="434" alt="Custom Dashboards" src="https://github.com/user-attachments/assets/d058c97e-61c8-4434-94ab-6099ccf5b28f" />

#### Step 5: Create a New Dashboard

1. Click **New Dashboard** in the top-right corner of the screen.

   <img width="1365" height="128" alt="New dashboard" src="https://github.com/user-attachments/assets/db03fe51-5a1e-4356-bee4-baa92e89ef6c" />

2. Name Your Dashboard: A prompt asks for a dashboard name. Enter a descriptive name (for example, "Network Security Monitoring").

3. Click **Create**. The dashboard is created.

   ![image](https://github.com/user-attachments/assets/636dbf3e-a15a-44e6-96e5-c81f33fea5cc)

#### Step 6: Edit the Dashboard

1. Dashboard is Empty: The new dashboard is empty at first. You will add the widgets and data sources in the next steps.

   ![image](https://github.com/user-attachments/assets/7be1e007-d832-4481-89bb-6f1f3a84b841)

2. Edit JSON Configuration: Click the three dots (menu icon) in the top-right corner of the dashboard page and select **Edit JSON** from the dropdown menu.

   ![image](https://github.com/user-attachments/assets/5df4ce4f-0126-4d0d-a62b-94d7505ddff8)

3. Replace JSON Code: Replace the existing code with the code from the matching dashboard file in the [`dashboards/native-legacy`](https://github.com/corelight/CorelightForSentinelOne/tree/main/dashboards/native-legacy) folder. This populates your dashboard with the correct widgets and data sources.

   ![image](https://github.com/user-attachments/assets/d880d249-4a4a-40e2-8a5b-878ecccff0cc)

4. Save the File: Click **Save File** in the bottom-right corner to apply the configuration.

   ![image](https://github.com/user-attachments/assets/35a0222e-4543-467a-8e4f-fedc9a0811da)

5. After you save the JSON file, the dashboard is populated and displays a variety of charts, graphs, and data visualizations.

---
