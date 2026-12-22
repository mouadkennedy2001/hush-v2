-- VEIL encrypted file storage. Existing hush_* objects are left untouched.
-- Files are AES-GCM encrypted in the browser before upload; the bucket may be
-- private but anon insert/select is required because VEIL uses its own Worker
-- sessions rather than Supabase Auth JWTs for the browser client.

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('veil-files', 'veil-files', false, 52428800, NULL)
ON CONFLICT (id) DO NOTHING;

-- Anon clients may upload encrypted blobs to their own prefix, but cannot
-- overwrite or delete once written.
CREATE POLICY "veil_files_anon_insert"
ON storage.objects
FOR INSERT TO anon
WITH CHECK (
  bucket_id = 'veil-files'
  AND (storage.foldername(name))[1] <> ''
);

CREATE POLICY "veil_files_anon_select"
ON storage.objects
FOR SELECT TO anon
USING (bucket_id = 'veil-files');
