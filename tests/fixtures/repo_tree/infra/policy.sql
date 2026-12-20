-- A file that names nothing, so symbol "module" is correct here.
grant select on public.articles to anon;
revoke select (internal_notes) on public.articles from anon;
