# Hacker News

Front page, new, Ask and Show stories, comments, search and user profiles.

Tools: `hackernews_list_top`, `hackernews_list_new`, `hackernews_list_ask`, `hackernews_list_show`, `hackernews_get_items`, `hnsearch_search_stories`, `hnsearch_search_comments`, `hnsearch_get_user`.

## Set up

```sh
packs/install.sh hackernews my-collar
collar call --config my-collar/collar.json hackernews_list_top '{"limit":5}'
```

No account and no key.

## Good to know

- The lists give IDs. `hackernews_get_items` reads up to 20 at once.
- Search comes from Algolia, the search service that Hacker News itself links to. It accepts filters such as `points>100`.
