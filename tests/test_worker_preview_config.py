"""Preview isolation regression: no live credentials or deployment required."""
import json
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent

class PreviewIsolation(unittest.TestCase):
    def setUp(self):
        self.config=json.loads((ROOT/'wrangler.jsonc').read_text())
        self.preview=self.config['previews']

    def test_preview_only_uses_reviewed_resources(self):
        self.assertEqual(set(self.preview),{'durable_objects','ratelimits'})
        self.assertEqual(self.preview['durable_objects'],self.config['durable_objects'])
        for binding in self.preview['durable_objects']['bindings']:
            self.assertEqual(set(binding),{'name','class_name'})
        self.assertTrue(any('OmegaSignal' in m.get('new_sqlite_classes',[]) for m in self.config['migrations']))
        self.assertNotIn('migrations',self.preview)
        self.assertNotIn('triggers',self.preview)

    def test_preview_rate_limits_do_not_share_production_budget(self):
        prod={r['name']:r for r in self.config['ratelimits']}
        preview={r['name']:r for r in self.preview['ratelimits']}
        self.assertEqual(set(prod),set(preview))
        ids={r['namespace_id'] for r in preview.values()}
        self.assertEqual(len(ids),len(preview))
        self.assertFalse(ids & {r['namespace_id'] for r in prod.values()})
        for name in prod:
            self.assertEqual(prod[name]['simple'],preview[name]['simple'])

    def test_production_controls_still_present(self):
        self.assertTrue(self.config['assets']['run_worker_first'])
        self.assertEqual(self.config['assets']['binding'],'ASSETS')
        self.assertEqual(self.config['main'],'worker/guard.mjs')
        self.assertIn('*/15 * * * *',self.config['triggers']['crons'])
        self.assertEqual(self.config['durable_objects']['bindings'][0]['class_name'],'OmegaSignal')
