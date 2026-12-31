# Adding an AI agent to CredLoop

Start with one app version and one operation. A report or a test case is useful even if you don’t plan to write an adapter.

## 1. Describe the setup

Search [existing issues](https://github.com/kentnguyen02/credloop/issues) for the app name. Add evidence to an existing thread or use [App support](https://github.com/kentnguyen02/credloop/issues/new/choose). Include the OS, app version, provider type, expected operation and current behavior. Link the vendor’s public configuration guide.

For example, “The app reads a provider URL from a JSON file. Can Discover Apps recognize this layout?” is a useful first question. Check whether the app supports changing the endpoint independently of the key.

## 2. Build a synthetic example

Write an example from scratch using public field names. This fictional JSON illustrates the minimum shape. Adapt it to the documented format for your app.

```json
{
  "provider": "example-provider",
  "apiKey": "FAKE_KEY_FOR_TESTING",
  "baseURL": "https://api.example.com/v1",
  "model": "example-model"
}
```

Keep real keys, references, logs, private URLs and personal paths out of the example. Use a temporary profile and isolated test doubles. Leave the live Vault, clipboard and installed apps untouched.

## 3. Test one capability at a time

| Capability | Evidence to include |
| --- | --- |
| Detection | Show which executable or file identifies the app. Include a negative case such as an empty directory. |
| Configuration discovery | Show which provider, key field and endpoint belong together. Check a second unrelated entry. |
| Protection | Confirm that the selected key and endpoint change together and unrelated settings stay intact. |
| Connection verification | Distinguish a mock response from a confirmed model call. A saved configuration or HTTP 200 alone is insufficient. |
| Recovery | Check restore and rollback after a failed write. Include a second app sharing the credential and verify it remains unchanged. |

For a read-only contribution, mark write and recovery operations as untested. Where the app cannot redirect requests, document that limitation before proposing a configuration change.

## 4. Find the right starting point

- [Agent catalog](../src/cloak-core/agentCatalog.js) lists app identifiers, home directories, configuration formats and executable names.
- [Consumer presence tests](../test/unit/consumerPresence.test.js) show how to create and remove a temporary profile. Start with a failing test for the missing behavior.
- [Integration plan tests](../test/unit/integrationPlan.test.js) cover verification failures and recovery. Reuse the existing [integration plan](../src/cloak-core/integrationPlan.js) for writes.
- [Binding tests](../test/integration/bindingRotate.test.js) show how to check that an operation targets only the intended configuration.

Run the relevant test from the repository root, then follow the [submission checklist](../CONTRIBUTING.md#submit-a-change). List the capabilities you verified, the test environment and any limitations in your pull request.
