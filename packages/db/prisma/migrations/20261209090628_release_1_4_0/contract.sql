-- Release contract: the scheduled deletions of the migrations 20261209090628_release_1_4_0 replaces, in order.

-- wssp:from 20261209041003_active_template_slugs
-- DropIndex
DROP INDEX "sandbox_logical_template_userId_slug_key";
