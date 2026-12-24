# Agent team

Two agents share a workspace and send each other requests. `writer` does the work, and
`reader` reviews it: it can write only below `workspace/reviews`. They can run in different
clients, for example Claude Code and Codex.

## Set up

You need [nats-server](https://github.com/nats-io/nats-server/releases) 2.12 or newer, which
keeps the messages in JetStream on your computer.

```sh
packs/install.sh agent-team my-collar
nats-server -js -a 127.0.0.1 -p 4222 -sd ./nats-data    # in its own terminal
collar serve --config my-collar/collar.json --http 127.0.0.1:8787
```

Connect each client to `http://127.0.0.1:8787/connector/mcp` with its own key from
`my-collar/keys`. [Connecting agents](../../docs/connecting-agents.md) has the entry for
your client.

## Try it

Tell the first agent:

> Write a plan in workspace/plan.md. Then ask reader to review it with agent_message_send,
> wait for the answer with agent_message_wait, and work in the comments.

And the second:

> Wait for requests with agent_message_wait. For each one, read the file it names, write your
> review to workspace/reviews, and answer with agent_message_reply.

## Good to know

- A request stays open until the recipient answers `done` or `rejected`, also if a client restarts.
- A message gives no rights. What the recipient can do depends on its own row in the policy.
- An agent sees a message only when it looks. Neither client is woken up.
- For a third agent, run `packs/install.sh agent-team my-collar NAME`. It gets the grants of `writer`.
- [Messaging](../../docs/messaging.md) covers topics, deadlines and the stream settings.
