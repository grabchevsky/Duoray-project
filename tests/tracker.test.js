const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const test = require('node:test');
const vm = require('node:vm');
const {setImmediate: settle} = require('node:timers/promises');

const php = readFileSync(join(__dirname, '../duolytics/duolytics-app.php'), 'utf8');
const tracker = php.match(/clientAsset\('track\.js',<<<'JS'\r?\n([\s\S]*?)\r?\nJS\r?\n/)[1];

function page({duration = '1', visible = true, accept = () => true} = {}) {
    let now = 0;
    const events = [];
    const location = {pathname: '/home'};
    const document = new EventTarget();
    document.currentScript = {dataset: {site: 'a'.repeat(32), duration}};
    document.visibilityState = visible ? 'visible' : 'hidden';
    const window = new EventTarget();
    window.navigation = new EventTarget();
    vm.runInNewContext(tracker, {
        document, window, location, performance: {now: () => now},
        async fetch(url, {body}) {
            const event = JSON.parse(body);
            events.push(event);
            return {ok: await accept(event), json: async () => ({ok: true})};
        },
    });
    return {
        events,
        wait(ms) { now += ms; },
        visible(value) {
            document.visibilityState = value ? 'visible' : 'hidden';
            document.dispatchEvent(new Event('visibilitychange'));
        },
        fire(name) { window.dispatchEvent(new Event(name)); },
        navigate(path) {
            location.pathname = path;
            window.navigation.dispatchEvent(new Event('navigatesuccess'));
            window.dispatchEvent(new Event('popstate'));
        },
    };
}

test('returning to a tab resumes one view, excludes background time and preserves fractions', async () => {
    const p = page();
    await settle();
    p.wait(600);
    p.visible(false);
    p.wait(120000);
    p.visible(true);
    p.wait(1800);
    p.visible(false);
    p.fire('pagehide');
    p.wait(60000);
    p.visible(true);
    p.wait(1000);
    p.fire('pageshow');
    p.wait(2600);
    p.fire('pagehide');
    p.visible(false);
    assert.deepEqual(p.events.map(e => [e.kind, e.seconds, e.continuation]), [
        ['view', 0, undefined], ['duration', 2, false], ['duration', 4, true],
    ]);
});

test('a page restored from cache resumes timing and each SPA route has its own sample', async () => {
    const p = page({visible: false});
    p.wait(3000);
    assert.equal(p.events.length, 0);
    p.visible(true);
    await settle();
    p.wait(2000);
    p.fire('pagehide');
    p.wait(6000);
    p.fire('pageshow');
    p.wait(4000);
    p.navigate('/other');
    await settle();
    p.wait(3000);
    p.visible(false);
    assert.deepEqual(p.events.map(e => [e.path, e.kind, e.seconds, e.continuation]), [
        ['/home', 'view', 0, undefined], ['/home', 'duration', 2, false],
        ['/home', 'duration', 4, true], ['/other', 'view', 0, undefined],
        ['/other', 'duration', 3, false],
    ]);
});

test('a late view response flushes only its own visible time, a rejected view has no duration', async () => {
    let resolve;
    const pending = new Promise(done => { resolve = done; });
    const p = page({accept: e => e.path === '/home' ? pending : false});
    p.wait(1200);
    p.visible(false);
    p.wait(5000);
    p.visible(true);
    p.wait(1800);
    p.navigate('/other');
    await settle();
    p.wait(4000);
    p.visible(false);
    assert.deepEqual(p.events.map(e => e.kind), ['view', 'view']);
    resolve(true);
    await settle();
    assert.deepEqual(p.events.map(e => [e.path, e.kind, e.seconds]), [
        ['/home', 'view', 0], ['/other', 'view', 0], ['/home', 'duration', 3],
    ]);
});

test('the 30-minute limit applies to the sum of visible intervals', async () => {
    const p = page();
    await settle();
    for (const ms of [1799500, 9000, 5000]) {
        p.wait(ms);
        p.visible(false);
        p.visible(true);
    }
    assert.deepEqual(p.events.map(e => e.seconds), [0, 1799, 1]);
});

test('with timing disabled tab switches do not send additional events', async () => {
    const p = page({duration: '0'});
    await settle();
    p.wait(2500);
    p.visible(false);
    p.visible(true);
    p.wait(3500);
    p.fire('pagehide');
    assert.deepEqual(p.events.map(e => e.kind), ['view']);
});
