package com.emanuelef.remote_capture.yka.diagnostics;

import org.junit.Assert;
import org.junit.Test;

import java.io.File;
import java.nio.file.Files;

public class YkaDiagnosticRepositoryTest {
    @Test public void persistenceNeverRunsOnTheCallingThread() throws Exception {
        File file = new File(Files.createTempDirectory("yka-diag").toFile(),
                "yka-diagnostics.json");
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository(5, file, 500L);
        YkaDiagnosticSession session = new YkaDiagnosticSession("s-1", null);
        session.put("traffic", "bytes_sent", 10);

        long started = System.nanoTime();
        repository.add(session);
        repository.update(session);
        long elapsedMillis = (System.nanoTime() - started) / 1_000_000L;
        // The VPN packet thread calls this every 2 s; it must not wait for the write.
        Assert.assertTrue("add/update blocked for " + elapsedMillis + " ms",
                elapsedMillis < 250L);
        Assert.assertFalse(file.exists());

        repository.flush();
        YkaDiagnosticRepository reloaded = new YkaDiagnosticRepository(5, file, 0L);
        Assert.assertEquals("s-1", reloaded.latest().getSessionId());
    }

    @Test public void retainsOnlyMostRecentFiveSessions() {
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository();
        for (int i = 0; i < 7; i++) {
            repository.add(new YkaDiagnosticSession("s-" + i, null));
        }
        Assert.assertEquals(5, repository.snapshot().size());
        Assert.assertEquals("s-6", repository.latest().getSessionId());
        Assert.assertEquals("s-2", repository.snapshot().get(4).getSessionId());
    }

    @Test public void asyncWriteFailureRemainsVisibleUntilAWriteSucceeds() throws Exception {
        File directory = Files.createTempDirectory("yka-diag-failure").toFile();
        File parent = new File(directory, "pending");
        File file = new File(parent, "yka-diagnostics.json");
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository(5, file, 0L);
        YkaDiagnosticSession session = new YkaDiagnosticSession("saved-on-retry", null);
        repository.add(session);
        Assert.assertThrows(java.util.concurrent.ExecutionException.class, repository::flush);
        Assert.assertTrue(repository.persistenceFailed());

        Files.createDirectory(parent.toPath());
        repository.update(session);
        repository.flush();
        Assert.assertFalse(repository.persistenceFailed());
        Assert.assertEquals("saved-on-retry",
                new YkaDiagnosticRepository(5, file, 0L).latest().getSessionId());
    }

    @Test public void clearRemovesAllSessions() {
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository();
        repository.add(new YkaDiagnosticSession("s-1", null));
        repository.clear();
        Assert.assertTrue(repository.snapshot().isEmpty());
        Assert.assertNull(repository.latest());
    }

    @Test public void clearStaysClearedOnDiskWhenAnOldSessionReceivesAnUpdate() throws Exception {
        File file = new File(Files.createTempDirectory("yka-diag-clear").toFile(),
                "yka-diagnostics.json");
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository(5, file, 0L);
        YkaDiagnosticSession session = new YkaDiagnosticSession("cleared", null);
        repository.add(session);
        repository.flush();

        repository.clear();
        session.put("traffic", "bytes_sent", 42);
        repository.update(session);
        repository.flush();

        Assert.assertTrue(repository.snapshot().isEmpty());
        Assert.assertTrue(new YkaDiagnosticRepository(5, file, 0L).snapshot().isEmpty());
    }

    @Test public void updatingOlderAsyncSessionPreservesChronologicalOrder() {
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository();
        YkaDiagnosticSession older = new YkaDiagnosticSession("older", null);
        YkaDiagnosticSession newer = new YkaDiagnosticSession("newer", null);
        repository.add(older);
        repository.add(newer);

        older.put("upload", "state", "complete");
        repository.update(older);

        Assert.assertEquals("newer", repository.latest().getSessionId());
        Assert.assertEquals("older", repository.snapshot().get(1).getSessionId());
    }
}
