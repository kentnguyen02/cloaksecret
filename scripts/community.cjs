'use strict';

const { execFileSync } = require('node:child_process');
const repo = 'kentnguyen02/credloop';
const home = 'https://github.com/' + repo;
const marker = '<!-- credloop-community:v1 -->';
const messages = {
  welcome: "Thanks for opening your first pull request here! It's good to have you contributing to CredLoop. ❤️\n\nIf you enjoy using it, a ⭐ helps other developers find it too.",
  integration: "Thanks for suggesting an integration! A link to the app's public docs and a quick example of what you'd like to do would help us understand the use case. Please keep keys and private configs out of the thread.\n\nIf CredLoop is useful to you, a ⭐ is always appreciated.",
  completed: "Thanks for taking the time to open this issue. If you're still running into trouble, please let us know here.\n\nIf CredLoop helped you out, a ⭐ would mean a lot.",
};

async function run(event, api) {
  if (event.release || event.workflow_run) {
    const releases = event.release ? [event.release] : await api.published();
    for (const release of releases) {
      const tag = release.tag_name;
      if (release.draft || !release.published_at || !/^v\d+\.\d+\.\d+(?:-beta\.\d+)?$/.test(tag)) continue;
      if (event.workflow_run && !(Date.parse(release.published_at) >= Date.parse(event.workflow_run.created_at))) continue;
      if (!await api.exists(tag)) await api.announce(tag);
    }
    return;
  }

  const item = event.pull_request || event.issue;
  if (!item || item.user.type !== 'User' || item.user.login.toLowerCase() === event.repository.owner.login.toLowerCase()) return;
  const number = item.number;
  let kind;
  if (event.pull_request && event.action === 'opened') {
    const history = 'issues?state=all&sort=created&direction=asc&creator=' + encodeURIComponent(item.user.login);
    for await (const previous of api.list(history)) {
      if (previous.pull_request && previous.number < number) return;
    }
    kind = 'welcome';
  } else if (event.issue) {
    if (event.action === 'closed' && item.state_reason === 'completed') kind = 'completed';
    if ((event.action === 'opened' && item.labels.some(label => label.name === 'integration')) ||
        (event.action === 'labeled' && event.label.name === 'integration' && item.state === 'open')) kind = 'integration';
  }
  if (!kind) return;
  const path = 'issues/' + number + '/comments';
  for await (const comment of api.list(path)) {
    if (comment.user?.login === 'github-actions[bot]' && comment.body.includes(marker)) return;
  }
  await api.post(path, messages[kind] + '\n\n' + marker);
}

function github() {
  const gh = (...args) => JSON.parse(execFileSync('gh', ['api', ...args], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 }));
  const rest = path => 'repos/' + repo + '/' + path;
  const query = (source, variables) => gh('graphql', '-f', 'query=' + source, ...Object.entries(variables)
    .flatMap(([name, value]) => ['-f', name + '=' + value])).data;
  let categoryId, repositoryId;
  return {
    async *list(path) {
      for (let page = 1; ; page++) {
        const rows = gh(rest(path) + (path.includes('?') ? '&' : '?') + 'per_page=100&page=' + page);
        yield* rows;
        if (rows.length < 100) return;
      }
    },
    post(path, body) { gh(rest(path), '-f', 'body=' + body); },
    published() { return gh(rest('releases?per_page=100')); },
    exists(tag) {
      let cursor;
      do {
        const data = query('query($cursor:String){repository(owner:"kentnguyen02",name:"credloop"){id ' +
          'discussionCategories(first:50){nodes{id slug}} discussions(first:50,after:$cursor){nodes{title url} ' +
          'pageInfo{hasNextPage endCursor}}}}', cursor ? { cursor } : {}).repository;
        repositoryId = data.id;
        categoryId = data.discussionCategories.nodes.find(c => c.slug === 'announcements')?.id;
        if (!categoryId) throw Error('Announcements category unavailable');
        if (data.discussions.nodes.some(d => d.title === 'CredLoop ' + tag)) return true;
        cursor = data.discussions.pageInfo.hasNextPage && data.discussions.pageInfo.endCursor;
      } while (cursor);
      return false;
    },
    announce(tag) {
      const body = '[See what changed and download CredLoop ' + tag + '](' + home + '/releases/tag/' + tag + ').\n\n' +
        "Which app did you try it with? We'd love to hear what worked and what got in your way. Please leave out keys and private configuration.\n\n" +
        'If CredLoop has earned a spot in your workflow, a ⭐ on [GitHub](' + home + ') helps others discover it.';
      const result = query('mutation($repo:ID!,$category:ID!,$title:String!,$body:String!){createDiscussion(input:{' +
        'repositoryId:$repo, categoryId:$category, title:$title, body:$body}){discussion{url}}}',
      { repo: repositoryId, category: categoryId, title: 'CredLoop ' + tag, body });
      console.log(result.createDiscussion.discussion.url);
    },
  };
}

module.exports = run;
if (require.main === module && process.env.GITHUB_REPOSITORY === repo) {
  run(JSON.parse(require('node:fs').readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')), github())
    .catch(() => { console.error('Community notification failed. Check GitHub permissions and event data.'); process.exitCode = 1; });
}
