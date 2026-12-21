CREATE TABLE state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE attempts(
    run INTEGER, attempt INTEGER, title TEXT NOT NULL, sha TEXT NOT NULL,
    started TEXT NOT NULL, status TEXT NOT NULL, updated TEXT NOT NULL, trigger TEXT NOT NULL,
    PRIMARY KEY(run, attempt)
);
CREATE INDEX recent ON attempts(started DESC);
CREATE TABLE jobs(
    id INTEGER PRIMARY KEY, run INTEGER NOT NULL, attempt INTEGER NOT NULL,
    name TEXT NOT NULL, status TEXT NOT NULL, started TEXT NOT NULL, finished TEXT NOT NULL,
    notes TEXT NOT NULL, log_state TEXT NOT NULL DEFAULT 'pending',
    FOREIGN KEY(run, attempt) REFERENCES attempts
);
CREATE INDEX by_attempt ON jobs(run,attempt);
CREATE TABLE steps(job INTEGER REFERENCES jobs, number INTEGER, name TEXT, status TEXT, started TEXT, finished TEXT, PRIMARY KEY(job,number));
CREATE TABLE logs(job INTEGER REFERENCES jobs, seq INTEGER, data BLOB NOT NULL, PRIMARY KEY(job,seq));
CREATE TABLE evidence(job INTEGER REFERENCES jobs, message TEXT, PRIMARY KEY(job,message));
CREATE TABLE releases(id INTEGER PRIMARY KEY, tag TEXT, sha TEXT, published TEXT, withdrawn INTEGER DEFAULT 0);
CREATE TABLE assets(id INTEGER PRIMARY KEY, release INTEGER REFERENCES releases, name TEXT, bytes INTEGER, digest TEXT, removed INTEGER DEFAULT 0);
CREATE TABLE syncs(at TEXT PRIMARY KEY, prior TEXT, sha TEXT, outcome TEXT);
PRAGMA user_version=1;
