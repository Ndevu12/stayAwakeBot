"""How the rebuild reads names that are not UTF-8 where main reads them lossily: for each history case, main's value
and the rebuild's exact one for every field they differ in, with one line naming the difference. `{merge}` stands for the
merge's short id."""

EXACT_NAMES = {'a hand edit under a folder that is not UTF-8': {'fields': {'finding.evidence': ('1 new file(s) this merge added '
                                                                                  'that neither side had; e.g. '
                                                                                  "['d�/app.js'] (introduced file "
                                                                                  'absent from every parent '
                                                                                  '(review-evading)); liveness could '
                                                                                  'not be established; by t@t.test',
                                                                                  '1 file(s) where this merge added '
                                                                                  'lines neither side had; e.g. '
                                                                                  "['d�/app.js'] (recorded content "
                                                                                  'differs from the clean auto-merge '
                                                                                  'at a path that did NOT conflict — '
                                                                                  'git cannot produce this, so it '
                                                                                  'was edited during the merge); '
                                                                                  'liveness could not be '
                                                                                  'established; by t@t.test'),
                                                             'notes': (['Merge commit {merge} brought in 1 file(s) '
                                                                        'that could not be read in full, so it is '
                                                                        'not known to be clean: d�/app.js.'],
                                                                       [])},
                                                  'why': 'the rebuild finds the file in the parents and names the '
                                                         'hand edit, where main reads it as a new file it then '
                                                         'cannot find'},
 'markers a side wrote under a name that is not UTF-8, with a merge base': {'fields': {'finding.confidence': ('confirmed',
                                                                                                              'heuristic'),
                                                                                       'finding.description': ('Merge '
                                                                                                               'commit '
                                                                                                               'carrying '
                                                                                                               'a '
                                                                                                               'known '
                                                                                                               'payload '
                                                                                                               'past '
                                                                                                               'review '
                                                                                                               '(the '
                                                                                                               "merge's "
                                                                                                               'own '
                                                                                                               'text '
                                                                                                               'matches '
                                                                                                               'a '
                                                                                                               'confirmed '
                                                                                                               'signature)',
                                                                                                               'Merge '
                                                                                                               'commit '
                                                                                                               'introducing '
                                                                                                               'content '
                                                                                                               'beyond '
                                                                                                               'a '
                                                                                                               'clean '
                                                                                                               '3-way '
                                                                                                               'merge '
                                                                                                               'of '
                                                                                                               'its '
                                                                                                               'parents '
                                                                                                               '(review-evading)'),
                                                                                       'finding.evidence': ('1 '
                                                                                                            'file(s) '
                                                                                                            'where '
                                                                                                            'this '
                                                                                                            'merge '
                                                                                                            'holds a '
                                                                                                            'known '
                                                                                                            'payload '
                                                                                                            'that '
                                                                                                            'neither '
                                                                                                            'parent '
                                                                                                            'held; '
                                                                                                            'e.g. '
                                                                                                            "['tools/.gitignore'] "
                                                                                                            '(entries '
                                                                                                            'a worm '
                                                                                                            'adds to '
                                                                                                            '.gitignore); '
                                                                                                            '1 of 1 '
                                                                                                            'still '
                                                                                                            'present '
                                                                                                            'in the '
                                                                                                            'working '
                                                                                                            'tree '
                                                                                                            'byte-for-byte; '
                                                                                                            'by '
                                                                                                            't@t.test',
                                                                                                            '1 new '
                                                                                                            'file(s) '
                                                                                                            'this '
                                                                                                            'merge '
                                                                                                            'added '
                                                                                                            'that '
                                                                                                            'neither '
                                                                                                            'side '
                                                                                                            'had; '
                                                                                                            'e.g. '
                                                                                                            "['tools/.gitignore'] "
                                                                                                            '(introduced '
                                                                                                            'file '
                                                                                                            'absent '
                                                                                                            'from '
                                                                                                            'every '
                                                                                                            'parent '
                                                                                                            '(review-evading)); '
                                                                                                            '1 of 1 '
                                                                                                            'still '
                                                                                                            'present '
                                                                                                            'in the '
                                                                                                            'working '
                                                                                                            'tree '
                                                                                                            'byte-for-byte; '
                                                                                                            'by '
                                                                                                            't@t.test'),
                                                                                       'finding.payload_paths': (['tools/.gitignore'],
                                                                                                                 []),
                                                                                       'finding.remediation': ('report',
                                                                                                               'manual'),
                                                                                       'finding.severity': ('critical',
                                                                                                            'medium'),
                                                                                       'finding.signature_id': ('evil-merge-payload',
                                                                                                                'evil-merge')},
                                                                            'why': 'the rebuild sees the markers the '
                                                                                   'side wrote, so the copy the '
                                                                                   'merge brought in is a new file '
                                                                                   'to review, not a payload no '
                                                                                   'parent held'},
 'markers an unrelated parent wrote under a name that is not UTF-8 (FE)': {'fields': {'finding.evidence': ('2 new '
                                                                                                           'file(s) '
                                                                                                           'this '
                                                                                                           'merge '
                                                                                                           'added '
                                                                                                           'that '
                                                                                                           'neither '
                                                                                                           'side '
                                                                                                           'had; '
                                                                                                           'e.g. '
                                                                                                           "['tools/.gitignore', "
                                                                                                           "'w�/.gitignore'] "
                                                                                                           '(introduced '
                                                                                                           'file '
                                                                                                           'absent '
                                                                                                           'from '
                                                                                                           'every '
                                                                                                           'parent '
                                                                                                           '(review-evading)); '
                                                                                                           '1 of 2 '
                                                                                                           'still '
                                                                                                           'present '
                                                                                                           'in the '
                                                                                                           'working '
                                                                                                           'tree '
                                                                                                           'byte-for-byte; '
                                                                                                           'by '
                                                                                                           't@t.test',
                                                                                                           '1 new '
                                                                                                           'file(s) '
                                                                                                           'this '
                                                                                                           'merge '
                                                                                                           'added '
                                                                                                           'that '
                                                                                                           'neither '
                                                                                                           'side '
                                                                                                           'had; '
                                                                                                           'e.g. '
                                                                                                           "['tools/.gitignore'] "
                                                                                                           '(introduced '
                                                                                                           'file '
                                                                                                           'absent '
                                                                                                           'from '
                                                                                                           'every '
                                                                                                           'parent '
                                                                                                           '(review-evading)); '
                                                                                                           '1 of 1 '
                                                                                                           'still '
                                                                                                           'present '
                                                                                                           'in the '
                                                                                                           'working '
                                                                                                           'tree '
                                                                                                           'byte-for-byte; '
                                                                                                           'by '
                                                                                                           't@t.test'),
                                                                                      'finding.related_paths': (['tools/.gitignore',
                                                                                                                 'w�/.gitignore'],
                                                                                                                ['tools/.gitignore']),
                                                                                      'notes': (['Merge commit '
                                                                                                 '{merge} brought in '
                                                                                                 '1 file(s) that '
                                                                                                 'could not be read '
                                                                                                 'in full, so it is '
                                                                                                 'not known to be '
                                                                                                 'clean: '
                                                                                                 'w�/.gitignore.'],
                                                                                                [])},
                                                                           'why': 'the rebuild finds the folder an '
                                                                                  'unrelated parent holds, where '
                                                                                  'main reads it as a new file it '
                                                                                  'then cannot find'},
 'markers an unrelated parent wrote under a name that is not UTF-8 (FF)': {'fields': {'finding.evidence': ('2 new '
                                                                                                           'file(s) '
                                                                                                           'this '
                                                                                                           'merge '
                                                                                                           'added '
                                                                                                           'that '
                                                                                                           'neither '
                                                                                                           'side '
                                                                                                           'had; '
                                                                                                           'e.g. '
                                                                                                           "['tools/.gitignore', "
                                                                                                           "'w�/.gitignore'] "
                                                                                                           '(introduced '
                                                                                                           'file '
                                                                                                           'absent '
                                                                                                           'from '
                                                                                                           'every '
                                                                                                           'parent '
                                                                                                           '(review-evading)); '
                                                                                                           '1 of 2 '
                                                                                                           'still '
                                                                                                           'present '
                                                                                                           'in the '
                                                                                                           'working '
                                                                                                           'tree '
                                                                                                           'byte-for-byte; '
                                                                                                           'by '
                                                                                                           't@t.test',
                                                                                                           '1 new '
                                                                                                           'file(s) '
                                                                                                           'this '
                                                                                                           'merge '
                                                                                                           'added '
                                                                                                           'that '
                                                                                                           'neither '
                                                                                                           'side '
                                                                                                           'had; '
                                                                                                           'e.g. '
                                                                                                           "['tools/.gitignore'] "
                                                                                                           '(introduced '
                                                                                                           'file '
                                                                                                           'absent '
                                                                                                           'from '
                                                                                                           'every '
                                                                                                           'parent '
                                                                                                           '(review-evading)); '
                                                                                                           '1 of 1 '
                                                                                                           'still '
                                                                                                           'present '
                                                                                                           'in the '
                                                                                                           'working '
                                                                                                           'tree '
                                                                                                           'byte-for-byte; '
                                                                                                           'by '
                                                                                                           't@t.test'),
                                                                                      'finding.related_paths': (['tools/.gitignore',
                                                                                                                 'w�/.gitignore'],
                                                                                                                ['tools/.gitignore']),
                                                                                      'notes': (['Merge commit '
                                                                                                 '{merge} brought in '
                                                                                                 '1 file(s) that '
                                                                                                 'could not be read '
                                                                                                 'in full, so it is '
                                                                                                 'not known to be '
                                                                                                 'clean: '
                                                                                                 'w�/.gitignore.'],
                                                                                                [])},
                                                                           'why': 'the rebuild finds the folder an '
                                                                                  'unrelated parent holds, where '
                                                                                  'main reads it as a new file it '
                                                                                  'then cannot find'},
 'two names a merge wrote that differ in one byte that is not UTF-8': {'fields': {'finding.evidence': ('1 new '
                                                                                                       'file(s) this '
                                                                                                       'merge added '
                                                                                                       'that neither '
                                                                                                       'side had; '
                                                                                                       'e.g. '
                                                                                                       "['dup�.txt'] "
                                                                                                       '(introduced '
                                                                                                       'file absent '
                                                                                                       'from every '
                                                                                                       'parent '
                                                                                                       '(review-evading)); '
                                                                                                       'liveness '
                                                                                                       'could not be '
                                                                                                       'established; '
                                                                                                       'by t@t.test',
                                                                                                       '2 new '
                                                                                                       'file(s) this '
                                                                                                       'merge added '
                                                                                                       'that neither '
                                                                                                       'side had; '
                                                                                                       'e.g. '
                                                                                                       "['dup�.txt', "
                                                                                                       "'dup�.txt'] "
                                                                                                       '(introduced '
                                                                                                       'file absent '
                                                                                                       'from every '
                                                                                                       'parent '
                                                                                                       '(review-evading)); '
                                                                                                       'liveness '
                                                                                                       'could not be '
                                                                                                       'established; '
                                                                                                       'by t@t.test'),
                                                                                  'finding.related_paths': (['dup�.txt'],
                                                                                                            ['dup�.txt',
                                                                                                             'dup�.txt']),
                                                                                  'notes': (['Merge commit {merge} '
                                                                                             'brought in 1 file(s) '
                                                                                             'that could not be read '
                                                                                             'in full, so it is not '
                                                                                             'known to be clean: '
                                                                                             'dup�.txt.'],
                                                                                            [])},
                                                                       'why': 'the rebuild keeps both names a merge '
                                                                              'wrote, where main reads them as one '
                                                                              'name it then cannot find'}}
