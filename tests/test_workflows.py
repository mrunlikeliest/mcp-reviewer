import ast
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


class WorkflowTests(unittest.TestCase):
    def test_workflow_dependencies_and_secrets(self):
        workflow = yaml.load((ROOT / '.github/workflows/review.yml').read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(workflow['jobs']['assessment']['needs'], ['review', 'runtime'])
        self.assertNotIn('secrets', workflow['jobs']['runtime'])
        self.assertEqual(workflow['jobs']['runtime']['permissions'], {'contents': 'read'})
        runtime = (ROOT / '.github/workflows/runtime-discovery.yml').read_text()
        self.assertNotIn('OPENAI_API_KEY', runtime)
        self.assertNotIn('pull-requests: write', runtime)

    def test_all_embedded_python_compiles(self):
        for file in (ROOT / '.github/workflows').glob('*.yml'):
            data = yaml.load(file.read_text(), Loader=yaml.BaseLoader)
            for job in data.get('jobs', {}).values():
                for step in job.get('steps', []):
                    script = step.get('run', '')
                    if "<<'PY'" in script:
                        body = script.split("<<'PY'", 1)[1].split('\n', 1)[1].rsplit('\nPY', 1)[0]
                        ast.parse(body)


if __name__ == '__main__':
    unittest.main()
