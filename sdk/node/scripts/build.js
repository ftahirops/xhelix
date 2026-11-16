'use strict';
const {spawnSync} = require('node:child_process');
const {mkdirSync} = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
mkdirSync(path.join(root, 'build'), {recursive:true});
for (const [source, output, shared] of [
 ['native/packet.cc', 'build/packet.node', true],
 ['test/packet-fixture.cc', 'build/packet-fixture', false],
]) {
 const args = ['-std=c++17','-O2','-Wall','-Wextra','-Werror','-D_GNU_SOURCE'];
 if (shared) args.push('-fPIC','-shared','-I',process.env.NODE_INCLUDE_DIR || '/usr/include/node');
 args.push(path.join(root,source),'-o',path.join(root,output));
 const result=spawnSync(process.env.CXX || 'g++',args,{stdio:'inherit'});
 if (result.error || result.status !== 0) process.exit(result.status || 1);
}
