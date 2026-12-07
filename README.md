# HotUpdate for Apache Cordova

Over-the-air updates for mobile applications. Deliver supported web-layer updates directly to your users without submitting a new app store release for every change.

## Supported platforms

- ✅ Apache Cordova (Android and iOS)
- ✅ Monaca Cloud (Android and iOS)

## Features

- Over-the-air updates
- Signed update delivery
- Native update integration
- Centralised update management

## Pricing

| Plan | Applications | Price |
|---|---|---|
| Free | 1 app | $0 |
| Pro | Up to 100 apps | $9.99/month |

## Getting started

Visit the official HotUpdate platform to create your free account and follow the integration instructions.

**https://app.hotupdate.workers.dev/**

## Installation

`cordova plugin add https://github.com/phiasco12/hot-update.git`

## HotUpdate

Update faster. Spend less. Build more.

### Monthly active installations

This version adds a randomly generated installation identifier to update manifest checks. It is not used for advertising, hardware identification or update authentication. The HotUpdate server counts observed installations once per application and platform per UTC calendar month. Reinstalling or clearing app data may create a new identifier. Rebuild once to include the native metering changes. Update verification, activation, rollback and partial-file delivery are unchanged. See https://app.hotupdate.workers.dev/tutorials/usage.html.
