"""Prepare static evidence without posting an intermediate assessment."""
import json
import os
from pathlib import Path

from .collect_evidence import collect_evidence
from .evaluate_policy import evaluate_policy
from .extract_request import extract_request
from .fetch_source import fetch_source
from .github_review import github_api
from .scan_source import scan_source


def main():
    output = Path('.review-work/static')
    output.mkdir(parents=True, exist_ok=True)
    event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    repo = os.environ['GITHUB_REPOSITORY']
    number = int(event['issue']['number'])
    pr = github_api(f'repos/{repo}/pulls/{number}')
    context = {'pr_number': number, 'title': pr['title'], 'status': 'preparing'}
    try:
        request = extract_request(f"PR title: {pr['title']}\n\n{pr.get('body') or ''}")
        context['request'] = request.model_dump()
        if request.clarification_needed:
            context['status'] = 'clarification_required'
            return
        source = fetch_source(request.repository_url, request.requested_ref, request.subdirectory)
        context['source'] = source
        scan = scan_source(source['scan_directory'])
        baseline = evaluate_policy(str(Path(source['source_directory']).parent / 'source.json'), scan['report_path'])
        evidence = collect_evidence(str(Path(source['source_directory']).parent / 'source.json'), scan['report_path'])
        for name, value in [('scan.json', scan), ('policy.json', json.loads(Path(baseline['report_path']).read_text())), ('evidence.json', json.loads(Path(evidence['report_path']).read_text()))]:
            (output / name).write_text(json.dumps(value, indent=2))
        context['status'] = 'prepared'
        with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
            for key, value in {'source_url': source['repository_url'], 'source_commit': source['commit_sha'], 'source_subdirectory': source['subdirectory'] or ''}.items():
                if '\n' in value or '\r' in value:
                    raise ValueError('Invalid workflow output.')
                stream.write(f'{key}={value}\n')
    except Exception as error:
        context.update(status='incomplete', error=f'{type(error).__name__}: {error}'[:2000])
        raise
    finally:
        (output / 'request.json').write_text(json.dumps(context, indent=2))


if __name__ == '__main__':
    main()
