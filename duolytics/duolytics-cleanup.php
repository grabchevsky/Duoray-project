<?php
declare(strict_types=1);
// CLI only. Never put this file or its database in a public document root.
if(PHP_SAPI!=='cli'){http_response_code(404);exit;}
umask(0077);
$path=__DIR__.'/duolytics-private/duolytics.sqlite';
if(!is_file($path))exit(0);
try{
  $pdo=new PDO('sqlite:'.$path,null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
  $pdo->exec('PRAGMA busy_timeout=5000');
  $queries=[
   ['DELETE FROM hourly WHERE bucket<?',gmdate('Y-m-d H:00',time()-365*86400)],
   ['DELETE FROM challenges WHERE expires<?',time()],
   ['DELETE FROM passes WHERE expires<?',time()],
   ['DELETE FROM limits WHERE bucket<?',time()-86400]
  ];
  $pdo->beginTransaction();
  foreach($queries as [$sql,$cutoff]){$stmt=$pdo->prepare($sql);$stmt->execute([$cutoff]);}
  $pdo->commit();
}catch(Throwable $e){fwrite(STDERR,"Duolytics cleanup failed.\n");exit(1);}
