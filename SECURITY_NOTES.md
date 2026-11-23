\# Security baseline



\- 2026-11-23: Anonymous requester can GET /recipes and see all recipes, including ones with "is\_public": false.

\- 2026-11-23: Anonymous requester can POST /recipes to create new recipes; new data is stored and visible to later GET /recipes calls.

\- 2026-11-23: Anonymous requester gets 405 Method Not Allowed when sending PUT /recipes/4 (route exists but update is not implemented).

\- 2026-11-23: Anonymous requester can DELETE /recipes/4 and remove an existing recipe; the deleted recipe no longer appears in GET /recipes responses.

