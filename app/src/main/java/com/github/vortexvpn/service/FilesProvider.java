package com.github.vortexvpn.service;

import android.content.res.AssetFileDescriptor;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.graphics.Point;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;

import java.io.FileNotFoundException;

/**
 * Hardened fail-closed DocumentsProvider stub.
 * <p>
 * Private application files under {@code /data/data/com.github.vortexvpn/files} (including
 * routing rules, DNS settings, and runtime artifacts) must never be exposed to external file
 * managers or the Android Storage Access Framework (SAF). All query operations return an empty
 * cursor and all file access/mutation operations unconditionally fail closed.
 */
public class FilesProvider extends DocumentsProvider {

    private static final String[] DEFAULT_ROOT_PROJECTION = new String[]{
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_AVAILABLE_BYTES
    };

    private static final String[] DEFAULT_DOCUMENT_PROJECTION = new String[]{
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE
    };

    @Override
    public boolean onCreate() {
        return false;
    }

    @Override
    public Cursor queryRoots(String[] projection) {
        return new MatrixCursor(projection != null ? projection : DEFAULT_ROOT_PROJECTION, 0);
    }

    @Override
    public Cursor queryDocument(String documentId, String[] projection) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, android.os.Bundle queryArgs) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public ParcelFileDescriptor openDocument(String documentId, String mode, CancellationSignal signal) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public AssetFileDescriptor openDocumentThumbnail(String documentId, Point sizeHint, CancellationSignal signal) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public String createDocument(String parentDocumentId, String mimeType, String displayName) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public void deleteDocument(String documentId) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public String getDocumentType(String documentId) throws FileNotFoundException {
        throw new FileNotFoundException("External document provider access is disabled for security");
    }

    @Override
    public Cursor querySearchDocuments(String rootId, String query, String[] projection) throws FileNotFoundException {
        return new MatrixCursor(projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION, 0);
    }

    @Override
    public boolean isChildDocument(String parentDocumentId, String documentId) {
        return false;
    }
}
