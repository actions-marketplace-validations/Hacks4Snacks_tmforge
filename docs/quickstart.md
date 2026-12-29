# Quick start

Build a payments diagram, check it for missing security information, and create an HTML report.
Use the CLI below, or [do the same in the browser](#do-the-same-in-the-browser).

## Prerequisites

Install the [CLI](installation.md) and run the commands in an empty directory. They create local
files and do not require a server. Check that the CLI is on your `PATH`:

```bash
tmforge --version
```

## 1. Create a model

```bash
tmforge new payments.tm7 --name "Payments"
```

You can open `payments.tm7` in Studio or the Microsoft Threat Modeling Tool.

## 2. Add elements

Place the API and store inside the service boundary. Leave the customer outside. The aliases
(`customer`, `checkout`, and `orders`) are names you can use in later commands.

```bash
tmforge add boundary payments.tm7 --alias service --name "Payment service" --left 300 --top 50 --width 700 --height 360
tmforge add external payments.tm7 --alias customer --name "Customer browser" --left 40 --top 120
tmforge add process payments.tm7 --alias checkout --name "Checkout API" --boundary service
tmforge add store payments.tm7 --alias orders --name "Orders DB" --boundary service
```

## 3. Connect elements with data flows

For this example, the customer submits orders over HTTPS. Leave the database connection's
protocol unspecified so you can see how Studio reports missing information.

```bash
tmforge connect payments.tm7 --source customer --target checkout --name "Submit order (HTTPS)" \
  --property Protocol=HTTPS --property Port=443
tmforge connect payments.tm7 --source checkout --target orders --name "Store order"
```

## 4. Inspect it

```bash
tmforge list flows payments.tm7
tmforge render payments.tm7 --plain
```

The flow list should contain **Submit order (HTTPS)** and **Store order**.

## 5. Validate

```bash
tmforge analyze payments.tm7 --reportFolder findings
```

Look for **TM1008** on **Store order**. Exit `2` means analysis found an issue at or above the
threshold (errors by default); you can continue to the report. Exit `0` means the threshold
was not reached. Exit `1` means the command failed. On a real model, record the protocol only
after checking what the connection uses.

## 6. Report

Create the model report for a design review:

```bash
tmforge report payments.tm7 --out payments.html
```

Open `payments.html` to see the diagram and threat model. The `findings/` directory from step 5
contains the separate analysis reports, including SARIF for code scanning.

## Do the same in the browser

1. Open [Studio](https://hacks4snacks.github.io/tmforge/) and choose **Open File** to open `payments.tm7`.
  Starting without the CLI? Drag an **External Entity**, **Process**, and **Data Store** onto the
  canvas. Rename them, place a **Trust Boundary** around the service, and drag between ports to connect them.
2. Choose **Analyze**. Select a finding to locate its subject, then inspect its properties.
3. Choose **Export > Printable assessment** for the HTML report or **Export > Interactive threat model** for an offline walkthrough. Use **Save** to keep model edits.

## A minimal CI gate

```bash
tmforge analyze payments.tm7 --max-severity warning --reportFolder findings
```

This also fails the gate on warnings. See [CI integration](analysis-rules.md#ci-integration) for a
workflow, the [Studio guide](studio-guide.md) for editing, and [formats](formats.md) for conversion.
