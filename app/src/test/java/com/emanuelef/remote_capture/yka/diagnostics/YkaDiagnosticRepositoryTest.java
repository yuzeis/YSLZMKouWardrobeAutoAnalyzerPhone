package com.emanuelef.remote_capture.yka.diagnostics;

import org.junit.Assert;
import org.junit.Test;

public class YkaDiagnosticRepositoryTest {
    @Test public void retainsOnlyMostRecentFiveSessions() {
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository();
        for (int i = 0; i < 7; i++) {
            repository.add(new YkaDiagnosticSession("s-" + i, null));
        }
        Assert.assertEquals(5, repository.snapshot().size());
        Assert.assertEquals("s-6", repository.latest().getSessionId());
        Assert.assertEquals("s-2", repository.snapshot().get(4).getSessionId());
    }

    @Test public void clearRemovesAllSessions() {
        YkaDiagnosticRepository repository = new YkaDiagnosticRepository();
        repository.add(new YkaDiagnosticSession("s-1", null));
        repository.clear();
        Assert.assertTrue(repository.snapshot().isEmpty());
        Assert.assertNull(repository.latest());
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
