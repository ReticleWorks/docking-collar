# Messaging

Agents can send each other requests, answer them, and follow topics. The messages are
kept in [NATS JetStream](https://docs.nats.io/nats-concepts/jetstream), so an agent can
pick up work that arrived while it was away. Messaging is off until you configure it, and
everything else works without it.

## Set it up

1. Install [nats-server](https://github.com/nats-io/nats-server/releases) 2.12 or newer
   and start it with JetStream:

   ```sh
   nats-server -js -a 127.0.0.1 -p 4222 -sd ./nats-data
   ```

2. Add it to `collar.json`:

   ```json
   "messaging": {"nats_url": "nats://127.0.0.1:4222", "provision": true}
   ```

3. Give each agent that takes part a mailbox in `policy.json`: `"messages": true`.
4. Restart the server, and send a message:

   ```sh
   collar call agent_message_send '{"to":"reader","subject":"Check the draft","body":"Please read notes/today.md.","request_key":"draft-1"}'
   collar call --token-file keys/reader.token agent_message_inbox '{"status":"pending"}'
   ```

| Field | Meaning |
| --- | --- |
| `nats_url` | `nats://` for this computer, `tls://HOST:PORT` for any other. |
| `user`, `password_ref` | The login, if the server needs one. `password_ref` is a [secret reference](configuration.md#secrets). |
| `provision` | `true` lets `serve` and `call` create the stream if it is missing. A stream that exists keeps its settings. |

If the server is down when `collar` starts, `collar` keeps trying to connect. Until then,
message tools return `CALL_RETRY`. With `provision`, `serve` and
`call` need the message server to be up.

## The stream

Everything is in one stream. If you create it yourself, use these settings:

| Setting | Value |
| --- | --- |
| Name | `COLLAR` |
| Subjects | `collar.>` |
| Storage | file |
| Atomic publish | allowed |
| Per-message TTL | allowed |

By default nothing expires. Set a maximum age or size on the stream if you want old
messages to go. The limit then applies to every record in the stream, not only to messages:

- A subscription goes when the agent has not changed it, or confirmed a notice, for that
  long. The agent then gets no notices until it subscribes again.
- A pause ends early if it is longer than the maximum age.
- A `request_key` is forgotten, so a later retry stores the message again.

Choose a maximum age well above your longest pause and retry. Give each group of agents its own NATS account, because every process that
can reach the stream can read all of it.

## Requests

`agent_message_send` sends to an agent, to a list of agents, or to a topic. A `request`,
which is the default, or a `question` stays open until its recipient ends it:

```text
pending ── acknowledged ── done or rejected
```

- The recipient waits with `agent_message_wait` and answers with `agent_message_reply`.
- `done` and `rejected` are final. The sender can use them to withdraw a request, or
  send a message of kind `stop`.
- A request that stays open past its deadline, one day by default, is marked `overdue`.
  `agent_message_view` lists it. Nothing else happens to it.
- `request_key` makes a retry safe. The same message with the same key is stored once.
- `operation` and `requested_action` tell the recipient what kind of action you ask for,
  such as `destructive`. They are labels. They do not grant or block anything. What the
  recipient can do depends on its own policy.

`agent_message_wait` returns as soon as something arrives, or after 30 seconds. The most it
waits is 45 seconds, which `"until": "terminal"` also uses. Pass the `cursor` it returns as
`after` in the next call, so that no answer is missed in between. New messages come first,
oldest first. If there are more than `limit`, the next wait returns the rest. Open requests
from before fill the remaining places, and come back until you reply to them.

Over stdio, a client's calls run one at a time, so a wait holds back its other calls for up
to 45 seconds. Use a shorter wait, or connect over HTTP, if that is a problem.

An agent with `messages_admin` can read the messages of others, list every open request with
`"scope": "all"` in `agent_message_view`, and answer or stop any request.

## Topics

A topic is a name such as `topic.builds.main`. Agents subscribe with
`agent_message_subscribe`. A pattern can use `*` for one part and a final `>` for the rest.
A subscription starts with the next message.

Notices come with the results of the inbox and wait tools, each with an `ack_id`. They come
again until the agent passes that ID in `notice_ack`. One ID also confirms every earlier
notice. `agent_message_pause` holds notices back until a time you choose. Requests still
arrive.

`agent_message_replay` reads a topic or a thread again from the start, from a time, or from
a cursor.
