<?php

//EXPLAINER and simple implementation of HMAC in PHP.
//----
//We rewrite PHP's native hash_hmac() function for academic purposes.
//At a stretch, this could replace PHP's native hash_hmac() function
//(though note the rewrite here still uses other hash_*() functions from PHP's "Hash" core extension).

//@link https://en.wikipedia.org/wiki/HMAC
//@link https://medium.com/@short_sparrow/how-hmac-works-step-by-step-explanation-with-examples-f4aff5efb40e
//@link https://www.freeformatter.com/hmac-generator.html

//---- TESTS ----------------
//algo = hashing algo - must be one from hash_hmac_algos()
//data = the message string in question
//key = the shared secret
$tests = [
    //shorter keys
    [
        'algo' => 'md5',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => 'sharedsecret',
    ],
    [
        'algo' => 'sha1',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => 'sharedsecret',
    ],
    [
        'algo' => 'sha256',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => 'sharedsecret',
    ],
    [
        'algo' => 'sha512',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => 'sharedsecret',
    ],
    //key length identical to algo's block size
    [
        'algo' => 'md5',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => '0123456789012345678901234567890123456789012345678901234567890123',
    ],
    //longer keys
    [
        'algo' => 'sha1',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => '0123456789012345678901234567890123456789012345678901234567890123456789',
    ],
    [
        'algo' => 'sha256',
        'data' => 'The quick brown fox jumps over the lazy dog.',
        'key' => '0123456789012345678901234567890123456789012345678901234567890123456789',
    ],
];
//----/end TESTS----------------

//Make, according to the HMAC specification, a "block-sized" key
//for the given $key and $algo
function make_block_sized_key($algo, $key) {
    $blockSize = get_block_size_for_algo($algo);

	//if key is longer than blockSize, must shorten key by hashing it
	//(shortened key's length will then be <= blockSize)
	if (strlen($key) > $blockSize) {
		$key = hash($algo, $key, true);
	}

	//must zero pad (on the right) keys that are too short
	if (strlen($key) < $blockSize){
		return str_pad($key, $blockSize, chr(0));
	}

	//the key (which we may have hashed above) is exactly block-sized
	return $key;
}

//return the algo's block size in bytes
//$algo = hashing algo - must be one from hash_hmac_algos()
//NOTE there no longer seems to be a "true" PHP way to do this with
//the Hash extension - so this is a naive implementation suitable
//only for this file's test data
function get_block_size_for_algo($algo) {
    if ($algo === 'sha512') {
    	return 128;
    }

    return 64;
}

//our own version of hash_hmac()
function my_hmac($algo, $data, $key) {
	$blockSizedKey = make_block_sized_key($algo, $key);

	$blockSize = get_block_size_for_algo($algo);

	$paddedOuterKey = $blockSizedKey ^ str_repeat(chr(0x5c), $blockSize);
	$paddedInnerKey = $blockSizedKey ^ str_repeat(chr(0x36), $blockSize);

    return hash($algo, $paddedOuterKey . hash($algo, $paddedInnerKey . $data, true));
}

//----RUN TESTS----------------
foreach ($tests as $test) {
	//compare our function's results with those from the actual hash_hmac()
	$expectation = hash_hmac($test['algo'], $test['data'], $test['key']);
	$result = my_hmac($test['algo'], $test['data'], $test['key']);

	$resultWord = 'CORRECT';
	if ($result !== $expectation) {
		$resultWord = "*INCORRECT*, expected {$expectation}";
	}

	echo "my_hmac('{$test['algo']}', '{$test['data']}', '{$test['key']}'); = \n\t{$result} [{$resultWord}]" . PHP_EOL;
}
