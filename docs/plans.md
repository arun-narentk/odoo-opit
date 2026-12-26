# Query plan notes

```bash
psql -X -q -At -d yourdb -c "EXPLAIN (FORMAT JSON) SELECT ..." > plan.json
opit plan plan.json
```

`ANALYZE` adds real row counts but **runs the query**. Use it only on a test database, and never
for a statement that writes. The tool itself never connects to a database.

| Note | When |
|---|---|
| `seq_scan` | a filter threw away 1,000 rows or more per loop |
| `row_estimate` | expected and real rows differ 10 times or more |
| `nested_loop` | the inner side ran 100 times or more |
| `disk_sort` | a sort used disk |
| `buffer_reads` | a table read 1,000 blocks (8 MB) or more that were not in shared buffers |
| `temp_blocks` | a hash join wrote temporary blocks |

Buffer notes need `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)`.

All except parts of the plan shape need `ANALYZE`. A note is a place to look, not a fault.
## Show a plan under a finding

```bash
opit analyze profiles/ --plan 1a2b3c4d5e6f7a8b=plan.json
```

The id is printed in the report. A plan from `auto_explain` holds `Query Text`, so it can be passed
without an id and is matched by query shape. A plain `EXPLAIN` file does not hold its SQL.
The plan may use other values than the profile, so it can differ from what really ran.

## Compare two plans

```bash
opit plan before.json --against after.json
```

It lists how table reads and notes changed. You must give it two plans of the same query.

`opit compare before/ after/ --plan-before a.json --plan-after b.json` adds the same list to the
comparison report. Plan changes never change pass or fail.

Tested with PostgreSQL 16 plans made from temporary tables.
