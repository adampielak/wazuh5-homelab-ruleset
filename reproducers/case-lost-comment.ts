#!/usr/bin/env bun
/**
 * Two analysts comment on one case and the first comment disappears, although both saves return 200.
 *
 * The client sends the whole comments array, and the endpoint neither takes a document version nor
 * reports that the case changed in the meantime. The two reads and two writes run in a fixed order,
 * so the result does not depend on timing.
 *
 * Needs a Wazuh 5 test installation. Writes one synthetic finding and removes it.
 * Usage: the WAZUH_INDEXER_* variables of scripts/cm.ts and REPRODUCER_CONFIRM=test-installation,
 *        bun reproducers/case-lost-comment.ts
 */
import { check, reproduce, syntheticFinding, wazuhIndexer, type Doc } from "./lib";

await reproduce(async () => {
  const api = await wazuhIndexer();
  const finding = await syntheticFinding(api, `reproducer-comment-${Date.now()}`);
  try {
    const now = new Date().toISOString();
    const comment = (author: string) => ({ author, comment: `note from ${author}`, created_at: now, updated_at: now });
    const authors = (c: Doc) => c.comments.map((x: Doc) => x.author);

    check("case opened", await finding.updateCase({ title: "Synthetic", status: "active", severity: "low", comments: [comment("first")] }), 200);

    const seenByAnna = await finding.read();
    const seenByPiotr = await finding.read();
    check("anna saves", await finding.updateCase({ comments: [...seenByAnna.comments, comment("anna")] }), 200);
    check("stored comments", authors(await finding.read()), ["first", "anna"]);
    check("piotr saves the case opened before that", await finding.updateCase({ comments: [...seenByPiotr.comments, comment("piotr")] }), 200);
    check("stored comments, anna's is gone", authors(await finding.read()), ["first", "piotr"]);
  } finally {
    await finding.remove();
  }
});
