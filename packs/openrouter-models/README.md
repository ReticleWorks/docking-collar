# OpenRouter models

Compare AI models: prices, context lengths, features and providers.

Tools: `openrouter_list_models`, `openrouter_get_model`, `openrouter_list_model_endpoints`.

## Set up

```sh
packs/install.sh openrouter-models my-collar
collar call --config my-collar/collar.json openrouter_list_models '{"query":"claude","limit":3}'
```

No account and no key.

## Good to know

- This pack reads the public model list. It cannot run a model, and it needs no OpenRouter account.
- Prices are US dollars for one token. Multiply by 1,000,000 for the usual unit.
